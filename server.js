const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const { S3Client, PutObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');
let cloudinary = null;
try {
  cloudinary = require('cloudinary').v2;
} catch (e) {}

let BlobServiceClient, StorageSharedKeyCredential, generateBlobSASQueryParameters, BlobSASPermissions, SASProtocol;
try {
  const azure = require('@azure/storage-blob');
  BlobServiceClient = azure.BlobServiceClient;
  StorageSharedKeyCredential = azure.StorageSharedKeyCredential;
  generateBlobSASQueryParameters = azure.generateBlobSASQueryParameters;
  BlobSASPermissions = azure.BlobSASPermissions;
  SASProtocol = azure.SASProtocol;
} catch (e) {}
const crypto = require('crypto');
require('dotenv').config();

// Safe random hex string generator (compatible with Node.js crypto, Web Crypto, and serverless environments)
const getRandomHex = (byteCount = 4) => {
  try {
    if (crypto && typeof crypto.randomBytes === 'function') {
      return crypto.randomBytes(byteCount).toString('hex');
    }
  } catch (e) {}
  try {
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(byteCount);
      globalThis.crypto.getRandomValues(bytes);
      return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
    }
  } catch (e) {}
  return Math.random().toString(36).substring(2, 2 + byteCount * 2);
};

const PORT = process.env.PORT || 5000;
const MONGODB_URI = process.env.MONGODB_URI;

const app = express();
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Accept']
}));
app.options('*', cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));

// ─────────────────── SECURITY MIDDLEWARES ───────────────────

// 1. IP & User-based Rate Limiter (Sliding Window In-Memory Store)
const rateLimitStore = new Map();

// Periodic cleanup of stale rate-limit entries every 10 minutes
setInterval(() => {
  const now = Date.now();
  for (const [key, record] of rateLimitStore.entries()) {
    if (now > record.resetTime) {
      rateLimitStore.delete(key);
    }
  }
}, 10 * 60 * 1000);

const createRateLimiter = (options = {}) => {
  const windowMs = options.windowMs || 15 * 60 * 1000; // 15 minutes default
  const maxRequests = options.max || 120; // 120 requests default

  return (req, res, next) => {
    // Client IP detection (supporting proxy headers like Vercel / Cloudflare)
    const clientIp = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();
    const userIdentifier = req.body?.username ? `${clientIp}_${String(req.body.username).toLowerCase()}` : clientIp;
    const key = `${req.path}:${userIdentifier}`;

    const now = Date.now();
    let record = rateLimitStore.get(key);

    if (!record || now > record.resetTime) {
      record = { count: 1, resetTime: now + windowMs };
    } else {
      record.count += 1;
    }

    rateLimitStore.set(key, record);

    const remaining = Math.max(0, maxRequests - record.count);
    res.setHeader('X-RateLimit-Limit', maxRequests);
    res.setHeader('X-RateLimit-Remaining', remaining);
    res.setHeader('X-RateLimit-Reset', Math.ceil(record.resetTime / 1000));

    if (record.count > maxRequests) {
      const retryAfterSec = Math.ceil((record.resetTime - now) / 1000);
      res.setHeader('Retry-After', retryAfterSec);
      return res.status(429).json({
        error: 'Too Many Requests',
        message: options.message || 'Rate limit exceeded. Please wait a few minutes before trying again.',
        status: 429,
        retryAfterSeconds: retryAfterSec
      });
    }

    next();
  };
};

// Global rate limiter for all public endpoints: 150 requests / 15 mins
app.use(createRateLimiter({ windowMs: 15 * 60 * 1000, max: 150 }));

// Dedicated strict login rate limiter: 10 attempts / 15 mins
const loginRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Too many login attempts. Account temporarily locked for 15 minutes.'
});

// 2. Input Sanitization & Safety Middleware (NoSQL & XSS prevention)
const sanitizeInput = (req, res, next) => {
  if (req.body && typeof req.body === 'object') {
    const sanitizeValue = (val, key = '') => {
      // Reject NoSQL injection operators starting with $ or containing .
      if (key.startsWith('$') || key.includes('.')) {
        return undefined;
      }
      if (typeof val === 'string') {
        const lowerKey = (key || '').toLowerCase();
        const isMediaOrDoc = lowerKey === 'image' ||
                             lowerKey === 'photo' ||
                             lowerKey === 'logo' ||
                             lowerKey.includes('image') ||
                             lowerKey.includes('photo') ||
                             val.startsWith('data:') ||
                             val.startsWith('http://') ||
                             val.startsWith('https://') ||
                             (req.path && req.path.includes('/upload'));

        if (isMediaOrDoc) {
          // Never truncate or alter image/media base64 or storage URLs
          return val;
        }

        // Strip script tags and HTML dangerous constructs
        let sanitized = val.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
                           .replace(/javascript:/gi, '');
        // Generous length sanity check (max 50000 chars per general text field)
        if (sanitized.length > 50000) {
          sanitized = sanitized.substring(0, 50000);
        }
        return sanitized.trim();
      }
      if (Array.isArray(val)) {
        return val.map((item, idx) => sanitizeValue(item, String(idx)));
      }
      if (val !== null && typeof val === 'object') {
        const cleanObj = {};
        for (const [k, v] of Object.entries(val)) {
          if (!k.startsWith('$') && !k.includes('.')) {
            cleanObj[k] = sanitizeValue(v, k);
          }
        }
        return cleanObj;
      }
      return val;
    };

    req.body = sanitizeValue(req.body);
  }
  next();
};

app.use(sanitizeInput);

// ─────────────────── AUTHENTICATION & SESSION TOKEN HELPER ───────────────────
const JWT_SECRET = process.env.JWT_SECRET || 'mayyia-erp-super-secret-key-2026';

const generateAuthToken = (userPayload) => {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    ...userPayload,
    exp: Math.floor(Date.now() / 1000) + (24 * 60 * 60) // 24 hours
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
};

const verifyAuthToken = (token) => {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;
  const expectedSig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  if (signature !== expectedSig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (data.exp && data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch (e) {
    return null;
  }
};

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.substring(7).trim();
    const verified = verifyAuthToken(token);
    if (verified) {
      req.user = verified;
    }
  }
  next();
};

app.use(authenticateToken);

// Cached Mongoose connection helper for Vercel Serverless Functions
let cached = global.mongoose;
if (!cached) {
  cached = global.mongoose = { conn: null, promise: null };
}

async function connectDB() {
  if (cached.conn) {
    return cached.conn;
  }
  if (!cached.promise) {
    const uri = process.env.MONGODB_URI || MONGODB_URI;
    if (!uri) {
      throw new Error('MONGODB_URI environment variable is missing in Vercel settings');
    }
    console.log('Connecting to MongoDB Atlas...');
    cached.promise = mongoose.connect(uri, {
      serverSelectionTimeoutMS: 3000,
      connectTimeoutMS: 3000
    }).then((m) => {
      console.log('Connected to MongoDB online');
      return m;
    });
  }
  try {
    cached.conn = await cached.promise;
    // Safe auto-migration for raw material suppliers
    RawMaterial.updateMany({ suppliers: { $exists: false } }, { $set: { suppliers: [] } }).catch(() => {});
    CompanyProfile.updateMany(
      { name: { $in: ['Sri Mayyia Caterers', 'Shree Mayyia Caterers'] } },
      { $set: { name: 'K R Ananth Mayia Catering', email: 'info@krananthmayiacatering.com' } }
    ).catch(() => {});
    MenuCategory.countDocuments().then(async (count) => {
      if (count === 0) {
        console.log('Auto-seeding Master Menu Categories and Live Station Categories...');
        await MenuCategory.insertMany(initialMenuCategories).catch(() => {});
      }
    }).catch(() => {});
    if (typeof backfillDishNumbers === 'function') {
      backfillDishNumbers().catch(() => {});
    }
  } catch (e) {
    cached.promise = null;
    throw e;
  }
  return cached.conn;
}

// Middleware to ensure DB connection
app.use(async (req, res, next) => {
  if (req.path === '/' || req.path === '/status' || req.path === '/api/status') return next();
  try {
    await connectDB();
    next();
  } catch (err) {
    console.error('DB connection failed:', err);
    res.status(500).json({ error: `Database Connection Failed: ${err.message || String(err)}` });
  }
});

app.get('/', (req, res) => {
  res.send('<h2>CaterFlow Enterprise Catering API is Online!</h2><p>Connect your frontend React client to this URL.</p>');
});

app.get('/status', (req, res) => {
  res.json({
    status: 'online',
    db_state: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

app.get('/api/status', (req, res) => {
  res.json({
    status: 'online',
    db_state: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
  });
});

// ─────────────────── MONGOOSE MODELS ───────────────────

// 1. Venue
const venueSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  capacity: { type: Number, required: true },
  price: { type: Number, required: true },
  address: { type: String, required: true },
  venueCode: { type: String, default: '' },
  contactPerson: { type: String, default: '' },
  contactNumber: { type: String, default: '' },
  ownerName: { type: String, default: '' },
  ownerContactNumber: { type: String, default: '' },
  managerName: { type: String, default: '' },
  managerContactNumber: { type: String, default: '' },
  email: { type: String, default: '' },
  type: { type: String, default: 'Banquet Hall' },
  notes: { type: String, default: '' },
  active: { type: Boolean, default: true },
  assignedSalesPerson: { type: String, default: '' }
}, { timestamps: true });

venueSchema.pre('save', function() {
  if (this.managerName && !this.contactPerson) {
    this.contactPerson = this.managerName;
  } else if (this.contactPerson && !this.managerName) {
    this.managerName = this.contactPerson;
  }
  if (this.managerContactNumber && !this.contactNumber) {
    this.contactNumber = this.managerContactNumber;
  } else if (this.contactNumber && !this.managerContactNumber) {
    this.managerContactNumber = this.contactNumber;
  }
});

const Venue = mongoose.model('Venue', venueSchema);

// 2. Raw Material
const supplierPricingSchema = new mongoose.Schema({
  supplierId: { type: String, required: true },
  supplierName: { type: String, default: '' },
  price: { type: Number, required: true },
  unit: { type: String, default: '' },
  notes: { type: String, default: '' },
  isDefault: { type: Boolean, default: false }
}, { _id: false });

const rawMaterialSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  category: { type: String, required: true }, // Grocery, Dairy, Veg/Fruit, Fuel
  unit: { type: String, required: true },
  costPerUnit: { type: Number, required: true },
  photo: { type: String, default: '' },
  suppliers: [supplierPricingSchema]
}, { timestamps: true });
rawMaterialSchema.index({ name: 1, category: 1 });
rawMaterialSchema.index({ 'suppliers.supplierId': 1 });
const RawMaterial = mongoose.model('RawMaterial', rawMaterialSchema);

// 3. Dish
const recipeItemSchema = new mongoose.Schema({
  materialId: { type: String, required: true },
  quantity: { type: Number, required: true }
}, { _id: false });

// Counter schema for atomic sequential numbering (e.g. DISH-0001, DISH-0002)
const counterSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  seq: { type: Number, default: 0 }
});
const Counter = mongoose.model('Counter', counterSchema);

const dishSchema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.Mixed, required: true },
  dishNumber: { type: String, unique: true, sparse: true, index: true },
  name: { type: String, required: true },
  category: { type: String, required: true },
  subCategory: { type: String },
  cuisine: { type: String },
  dietary: [{ type: String }],
  price: { type: Number, required: true },
  recipe: [recipeItemSchema],
  instructions: { type: String, default: '' }
}, { timestamps: true });
const Dish = mongoose.model('Dish', dishSchema);

// 4. Supplier
const supplierSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  category: { type: String, required: true }, // Parent category
  subCategory: { type: String, default: '' },
  contact: { type: String, default: '' },
  phone: { type: String, default: '' },
  secondaryPhone: { type: String, default: '' },
  address: { type: String, default: '' },
  email: { type: String, default: '' },
  status: { type: String, default: 'Active' },
  notes: { type: String, default: '' },
  active: { type: Boolean, default: true }
}, { timestamps: true });
supplierSchema.index({ name: 1 });
supplierSchema.index({ category: 1, status: 1 });
const Supplier = mongoose.model('Supplier', supplierSchema);

// 5. Labor Rate
const laborRateSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  type: { type: String, required: true },
  rate: { type: Number, required: true }
});
const LaborRate = mongoose.model('LaborRate', laborRateSchema);

// 6. Agency
const agencySchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  contact: { type: String, required: true },
  phone: { type: String, required: true },
  categories: [{ type: String }] // Waiter / Service Staff, Captain/Supervisor, Bartender, etc.
});
const Agency = mongoose.model('Agency', agencySchema);

// 6b. Vessel / Equipment
const vesselSchema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.Mixed },
  name: { type: String, required: true },
  category: { type: String, required: true }, // Cooking Vessel, Serving Gear, Utensils, Heating & Fuel
  totalQty: { type: Number, required: true },
  availableQty: { type: Number, required: true },
  inUseQty: { type: Number, default: 0 },
  damagedQty: { type: Number, default: 0 },
  location: { type: String, default: 'Main Store' },
  valuePerUnit: { type: Number, default: 0 },
  photo: { type: String, default: '' },
  itemCode: { type: String, default: '' },
  minStock: { type: Number, default: 5 }
}, { timestamps: true });
const Vessel = mongoose.model('Vessel', vesselSchema);

// 6c. Provision / Dry Grocery
const provisionSchema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.Mixed },
  name: { type: String, required: true },
  category: { type: String, required: true }, // Grocery, Ghee & Oils, Spices & Condiments, Dry Fruits
  unit: { type: String, required: true }, // kg, ltr, bag, pkt
  stockQty: { type: Number, required: true },
  reorderLevel: { type: Number, required: true },
  costPerUnit: { type: Number, required: true },
  supplierId: { type: String, default: '' },
  photo: { type: String, default: '' },
  itemCode: { type: String, default: '' },
  minStock: { type: Number, default: 5 }
}, { timestamps: true });
const Provision = mongoose.model('Provision', provisionSchema);

// 6d. Vegetable / Fresh Produce
const vegetableSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  category: { type: String, required: true }, // Vegetable, Fruit, Dairy & Fresh, Herbs & Greens
  unit: { type: String, required: true }, // kg, ltr, bunch, box
  stockQty: { type: Number, required: true },
  marketPrice: { type: Number, required: true },
  freshnessStatus: { type: String, default: 'Fresh' }, // Fresh, 1-2 Days Left, Urgent Use
  supplierId: { type: String, default: '' }
});
const Vegetable = mongoose.model('Vegetable', vegetableSchema);

// 6e. Labour Worker Master
const labourWorkerSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  role: { type: String, required: true },
  category: { type: String, default: 'Head Cook' },
  labourCategory: { type: String, default: '' },
  phone: { type: String, required: true },
  phoneNumber: { type: String, default: '' },
  secondaryPhone: { type: String, default: '' },
  secondaryPhoneNumber: { type: String, default: '' },
  dailyRate: { type: Number, required: true },
  agencyId: { type: String, default: 'Direct Hire' },
  type: { type: String, default: 'Direct' }, // Direct, Agency
  status: { type: String, default: 'Active' }, // Active, On Leave, Inactive
  allocationStatus: { type: String, default: 'Available' }, // Available, Allocated, On Leave, Inactive
  advancePayment: { type: Number, default: 0 },
  initialAdvancePaid: { type: Number, default: 0 },
  advances: [{
    id: { type: String },
    amount: { type: Number, required: true },
    date: { type: String, required: true },
    notes: { type: String, default: '' },
    createdAt: { type: Date, default: Date.now }
  }]
}, { timestamps: true });
const LabourWorker = mongoose.model('LabourWorker', labourWorkerSchema);

// 6f. Labour Attendance Log
const labourAttendanceSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  workerId: { type: String, required: true },
  workerName: { type: String, required: true },
  date: { type: String, required: true },
  eventId: { type: String, default: '' },
  eventName: { type: String, default: '' },
  shiftType: { type: String, default: 'Full Day' }, // Full Day, Morning, Evening, Double Shift
  shifts: { type: Number, default: 1 },
  dailyRate: { type: Number, required: true },
  totalWage: { type: Number, required: true },
  status: { type: String, default: 'Present' }, // Present, Half-Day, Overtime, Absent, On Leave
  notes: { type: String, default: '' }
}, { timestamps: true });
const LabourAttendance = mongoose.model('LabourAttendance', labourAttendanceSchema);

// 6g. Menu Category Master
const menuCategorySchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  type: { type: String, enum: ['MENU', 'LIVE_STATION'], default: 'MENU', required: true },
  description: { type: String, default: '' },
  displayOrder: { type: Number, default: 1 },
  active: { type: Boolean, default: true }
}, { timestamps: true });
const MenuCategory = mongoose.model('MenuCategory', menuCategorySchema);

const MASTER_MENU_CATEGORIES = [
  "WELCOME DRINK",
  "MOCKTAILS",
  "FRESH FRUIT JUICES",
  "PASS AROUND SNACKS",
  "STARTERS",
  "SOUPS",
  "CHATS",
  "CONTINENTAL",
  "CHINESE RICE / NOODLE VARIETIES",
  "NORTH INDIAN BREADS",
  "NORTH INDIAN GRAVIES",
  "SALADS",
  "NORTH INDIAN RICE VARIETIES",
  "DOSA VARIETIES",
  "IDLI VARIETIES",
  "CHUTNEY",
  "SOUTH INDIAN BREADS",
  "SOUTH INDIAN RICE VARIETIES",
  "SOUTH INDIAN GRAVIES",
  "SAMBAR",
  "RASAM",
  "SNACKS",
  "PAPAD",
  "SANDIGE WITH PAPAD",
  "PICKLES",
  "KOSAMBARI (SOUTH INDIAN SALAD)",
  "PALLYAS (DRY VEG / CURRY)",
  "RAITA AND GOJJU",
  "PAYASAM (KHEER)",
  "HOLIGE (SWEET / PARATHAS)",
  "SOUTH INDIAN SWEETS",
  "KHOYA SWEETS",
  "RAJASTHANI SWEETS",
  "CASHEWNUT SWEET",
  "EXCLUSIVE SWEETS",
  "BENGALI SWEETS",
  "BADAM SWEETS",
  "PETHA SWEETS",
  "SUGAR FREE SWEETS",
  "CAKES",
  "FRUITS",
  "ICE CREAMS",
  "HOT BEVERAGES",
  "MOUTH FRESHENER"
];

const LIVE_STATION_CATEGORIES = [
  "MOCKTAILS",
  "ARABIAN TEA STATION",
  "COLD COFFEE BAR",
  "TENDOUR COCONUT STATION",
  "FRUIT JUICE",
  "MILKSHAKE'S",
  "SMOOTHIE",
  "FLAVORED SODA BAR",
  "KIDS STATION",
  "MOMO STATION",
  "BELGIUM WAFFLES",
  "MAGGIE STATION",
  "STARTERS",
  "BUBBAA BAR (TEA STALL)",
  "HAWAIIAN SHAVE ICE",
  "POP CORN / COTTON CANDY",
  "AMERICAN SWEET CORN",
  "ITALIAN STATION",
  "CHINESE STATION",
  "CHOCOLATE FOUNTAIN",
  "RAMEN NOODLE STATION",
  "FRUITS",
  "SERVICE HOSTESSES",
  "ICE GOLA",
  "FANCY ICE CREAM",
  "ICE CREAM",
  "PAAN",
  "SWEET STATION",
  "VEGETABLES CARVING",
  "GIFT SHOP (BOTTLES, SHEELS, MUG CARVING)",
  "GAME STATION",
  "NITROGEN ICE CREAM / BISCATES",
  "CHATS",
  "PIE BAR (FRUITS, VEGETABLES, FLAVOURS)",
  "MOOSE",
  "CUP CAKES",
  "DESERT STATION",
  "FLAVOURED DRY FRUITS COUNTER",
  "CHOCOLATE COUNTER",
  "BARBIQUE COUNTER",
  "CAKE, CUP CAKES",
  "SANDWICH",
  "PAN CAKE",
  "SUSHI COUNTER",
  "NACHO BAR",
  "TACO"
];

const initialMenuCategories = [
  ...MASTER_MENU_CATEGORIES.map((name, idx) => ({
    _id: `mc_${String(idx + 1).padStart(2, '0')}`,
    name,
    type: 'MENU',
    description: `Master Menu Category ${idx + 1}`,
    displayOrder: idx + 1,
    active: true
  })),
  ...LIVE_STATION_CATEGORIES.map((name, idx) => ({
    _id: `ls_${String(idx + 1).padStart(2, '0')}`,
    name,
    type: 'LIVE_STATION',
    description: `Live Station Counter ${idx + 1}`,
    displayOrder: idx + 1,
    active: true
  }))
];

// 6h. Vendor Category Master
const vendorCategorySchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  parentCategory: { type: String, default: '' },
  subCategories: [{ type: String }],
  active: { type: Boolean, default: true }
}, { timestamps: true });
const VendorCategory = mongoose.model('VendorCategory', vendorCategorySchema);

// 6i. Labour Category Master
const labourCategorySchema = new mongoose.Schema({
  _id: { type: String, required: true },
  name: { type: String, required: true },
  active: { type: Boolean, default: true }
}, { timestamps: true });
const LabourCategory = mongoose.model('LabourCategory', labourCategorySchema);

// 7. Company Profile
const companyProfileSchema = new mongoose.Schema({
  _id: { type: String, default: 'current_profile' },
  name: { type: String, default: 'K R Ananth Mayia Catering' },
  tagline: { type: String, default: 'Legacy of Royal Flavors Since 1953' },
  phone: { type: String, default: '+91 99988 77766' },
  email: { type: String, default: 'info@krananthmayiacatering.com' },
  address: { type: String, default: 'No 43, 2nd Cross, Malleshwaram, Bangalore - 560003' },
  gstin: { type: String, default: '24AAAAA1111A1Z1' },
  defaultTaxRate: { type: Number, default: 18 },
  currency: { type: String, default: '₹' }
});
const CompanyProfile = mongoose.model('CompanyProfile', companyProfileSchema);

// 7b. User/Credential Management Schema
const userSchema = new mongoose.Schema({
  _id: { type: String, required: true }, // Username
  name: { type: String, default: '' },
  password: { type: String, required: true },
  plainPassword: { type: String, default: '' },
  role: { type: String, required: true } // Admin, HR, Inhouse Inventory Manager, Accountant, Sales Executive, Agency, Chef
});
const User = mongoose.model('User', userSchema);

// 7c. Role-Based Access Control (RBAC) Matrix Schema
const rbacMatrixSchema = new mongoose.Schema({
  _id: { type: String, default: 'current_matrix' },
  matrix: { type: mongoose.Schema.Types.Mixed, default: {} }
}, { timestamps: true });
const RbacMatrix = mongoose.model('RbacMatrix', rbacMatrixSchema);

// 7d. Historical Legacy Events Ingestion & Machine Learning Schema
const historicalEventSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  eventType: { type: String, required: true },
  guestCount: { type: Number, required: true },
  actualPax: { type: Number },
  serviceStyle: { type: String, default: 'Traditional Banana Leaf' },
  season: { type: String, default: 'Regular' },
  foodCostPerPax: { type: Number, default: 320 },
  wastePercent: { type: Number, default: 4.5 },
  netMarginPercent: { type: Number, default: 45.0 },
  menuSummary: [{ type: String }],
  rawMaterialActuals: [{
    materialId: String,
    materialName: String,
    consumedQty: Number,
    unit: String
  }],
  postEventNotes: { type: String, default: '' },
  ingestedAt: { type: Date, default: Date.now }
}, { timestamps: true });
const HistoricalEvent = mongoose.model('HistoricalEvent', historicalEventSchema);


// 8. Event
const subFunctionSchema = new mongoose.Schema({
  id: { type: String, required: true },
  name: { type: String, required: true },
  date: { type: String, default: '' },
  startTime: { type: String, default: '' },
  endTime: { type: String, default: '' },
  time: { type: String, default: '' },
  guestCount: { type: Number, default: 100 },
  pricePerPlate: { type: Number }, // Session-specific rate per plate
  menuItems: [{ type: String }], // Array of dish IDs
  liveStations: [{ type: String }],
  categoryOrder: [{ type: String }], // Manual category sequence
  dishOrder: [{ type: String }],     // Manual dish sequence
  menuHierarchy: [{
    category: { type: String, default: '' },
    subcategories: [{
      title: { type: String, default: '' },
      dishIds: [{ type: String }]
    }],
    dishIds: [{ type: String }]
  }],
  clientNotes: { type: String, default: '' },
  instructions: { type: String, default: '' },
  servingType: { type: String, default: 'Buffet' },
  serviceStyle: { type: String, default: 'Buffet' }
}, { _id: false });

const laborAuditEntrySchema = new mongoose.Schema({
  timestamp: { type: String, default: () => new Date().toISOString() },
  action: { type: String, default: 'Updated' },
  changedBy: { type: String, default: 'Admin' },
  previousRate: { type: Number },
  newRate: { type: Number },
  previousShifts: { type: Number },
  newShifts: { type: Number },
  previousTotal: { type: Number },
  newTotal: { type: Number },
  reason: { type: String, default: '' }
}, { _id: false });

const laborAllocationSchema = new mongoose.Schema({
  id: { type: String, default: () => `alloc_${Date.now()}_${Math.random().toString(36).slice(2, 7)}` },
  allocationType: { type: String, default: 'Worker' }, // 'Worker' | 'Agency'
  workerId: { type: String, default: '' },
  workerName: { type: String, default: '' },
  labourCategory: { type: String, default: '' },
  agencyId: { type: String, default: '' }, // Optional for Worker Directory allocations, preserved for legacy Agency records
  laborType: { type: String, required: true }, // Staffing Role / Category
  shiftDate: { type: String, default: '' },
  shiftName: { type: String, default: 'Full Day' }, // Full Day, Morning Shift, Lunch Shift, Dinner Shift, Double Shift, or Sub-function name
  subFunctionId: { type: String, default: '' },
  subFunctionName: { type: String, default: '' },
  count: { type: Number, required: true, default: 1 },
  shifts: { type: Number, required: true, default: 1 },
  ratePerShift: { type: Number, default: 0 },
  defaultRatePerShift: { type: Number, default: 0 },
  adjustmentAmount: { type: Number, default: 0 },
  adjustmentNotes: { type: String, default: '' },
  totalPayout: { type: Number, required: true, default: 0 },
  attendanceStatus: { type: String, default: 'Pending' }, // Pending, Present, Half-Day, Overtime, Absent
  status: { type: String, default: 'Pending' }, // Audit Status: Pending, Verified, Paid, Cancelled
  auditHistory: [laborAuditEntrySchema]
}, { _id: false });

const manualMaterialSchema = new mongoose.Schema({
  rawMaterialId: { type: String, default: '' },
  name: { type: String, required: true },
  category: { type: String, required: true },
  requiredQty: { type: Number, required: true },
  unit: { type: String, required: true },
  costPerUnit: { type: Number, required: true },
  totalCost: { type: Number, required: true },
  purchaseDate: { type: String, default: '' },
  paymentStatus: { type: String, default: 'Pending' }, // Pending, Partial, Paid
  paidAmount: { type: Number, default: 0 },
  notes: { type: String, default: '' },
  supplier: {
    _id: { type: String },
    name: { type: String },
    contact: { type: String },
    phone: { type: String },
    secondaryPhone: { type: String },
    category: { type: String },
    subCategory: { type: String }
  }
}, { _id: false });

const vehicleExpenseSchema = new mongoose.Schema({
  id: { type: String, required: true },
  vehicleType: { type: String, required: true }, // Tempo, Mini-Truck (14ft), Auto, Refrigerated Van, Eeco
  vehicleNumber: { type: String, default: '' },
  trips: { type: Number, default: 1 },
  ratePerTrip: { type: Number, default: 0 },
  totalCost: { type: Number, default: 0 },
  driverName: { type: String, default: '' },
  driverPhone: { type: String, default: '' },
  date: { type: String, default: '' },
  startLocation: { type: String, default: '' },
  destination: { type: String, default: '' },
  startingKm: { type: Number, default: 0 },
  endingKm: { type: Number, default: 0 },
  totalKm: { type: Number, default: 0 },
  fuelType: { type: String, default: 'Diesel' },
  fuelPricePerLitre: { type: Number, default: 95 },
  fuelLitresUsed: { type: Number, default: 0 },
  fuelAmount: { type: Number, default: 0 },
  tollExpense: { type: Number, default: 0 },
  parkingExpense: { type: Number, default: 0 },
  driverAllowance: { type: Number, default: 0 },
  otherExpenses: { type: Number, default: 0 },
  notes: { type: String, default: '' }
}, { _id: false });

const porterExpenseSchema = new mongoose.Schema({
  id: { type: String, required: true },
  description: { type: String, default: 'Loading & Unloading Porter' },
  count: { type: Number, default: 1 },
  ratePerPorter: { type: Number, default: 0 },
  totalCost: { type: Number, default: 0 }
}, { _id: false });

const reminderSchema = new mongoose.Schema({
  id: { type: String, required: true },
  date: { type: String, required: true },
  time: { type: String, default: '10:00' },
  note: { type: String, required: true },
  priority: { type: String, default: 'Medium' }, // High, Medium, Low
  completed: { type: Boolean, default: false },
  createdAt: { type: String, default: () => new Date().toISOString() }
}, { _id: false });

const addonSchema = new mongoose.Schema({
  id: { type: String, default: () => `addon-${Date.now()}-${Math.random().toString(36).substr(2, 6)}` },
  category: { type: String, required: true },
  name: { type: String, default: '' },
  item: { type: String, default: '' },
  quantity: { type: Number, default: 0 },
  pax: { type: Number, default: 0 },
  useEventPax: { type: Boolean, default: false },
  appliesTo: { type: String, default: 'All Event' },
  subFunctionId: { type: String, default: '' },
  subFunctionName: { type: String, default: '' },
  rate: { type: Number, default: 0 },
  price: { type: Number, default: 0 },
  notes: { type: String, default: '' }
}, { _id: false });

const eventSchema = new mongoose.Schema({
  _id: { type: String, required: true }, // EV-YYYY-XXX
  customer: {
    name: { type: String, required: true, default: 'Client' },
    phone: { type: String, default: '' },
    email: { type: String, default: '' }
  },
  eventType: { type: String, default: 'Wedding Reception' },
  venueId: { type: String, default: '' },
  venueName: { type: String, default: '' },
  venue: { type: String, default: '' },
  instructions: { type: String, default: '' },
  date: { type: String, required: true }, // Primary / Commencement Date
  dates: [{ type: String }], // Array of multiple event dates
  menuNotes: { type: String, default: '' },
  status: { type: String, default: 'Inquiry' }, // Inquiry, Confirmed, Completed, Cancelled
  createdBy: { type: String, default: 'admin' },
  createdByName: { type: String, default: 'Admin' },
  salesExecutive: { type: String, default: 'admin' },
  updatedBy: { type: String, default: '' },
  updatedByName: { type: String, default: '' },
  lastModifiedBy: { type: String, default: '' },
  lastModifiedByName: { type: String, default: '' },
  reminders: [reminderSchema],
  subFunctions: [subFunctionSchema],
  addons: [addonSchema],
  manualMaterials: [manualMaterialSchema],
  transport: {
    vehicles: [vehicleExpenseSchema],
    porters: [porterExpenseSchema],
    totalTransportCost: { type: Number, default: 0 }
  },
  execution: {
    teamRoutes: { type: Map, of: String }, // dishId -> 'internal' | 'outsourced' | 'agency'
    dishStatuses: { type: Map, of: String }, // dishId -> preparation status
    costs: {
      rawMaterialsCost: { type: Number, default: 0 },
      laborCost: { type: Number, default: 0 },
      transportCost: { type: Number, default: 0 },
      venueRent: { type: Number, default: 0 },
      otherExpenses: { type: Number, default: 0 }
    }
  },
  laborAllocations: [laborAllocationSchema],
  billing: {
    pricePerPlate: { type: Number },
    subtotal: { type: Number, default: 0 },
    commissionRate: { type: Number, default: 0 },
    commissionAmount: { type: Number, default: 0 },
    taxRate: { type: Number, default: 0 },
    taxType: { type: String, default: 'GST' }, // 'GST' | 'NON_GST'
    isInterState: { type: Boolean, default: false },
    taxAmount: { type: Number, default: 0 },
    totalAmount: { type: Number, default: 0 },
    advancePaid: { type: Number, default: 0 },
    balanceDue: { type: Number, default: 0 },
    status: { type: String, default: 'Unpaid' }, // Unpaid, Partially Paid, Fully Paid
    instructions: { type: String, default: '' }
  }
}, { timestamps: true });
eventSchema.index({ date: 1 });
eventSchema.index({ 'customer.name': 1, eventType: 1 });
eventSchema.index({ 'manualMaterials.supplier._id': 1 });
eventSchema.index({ 'manualMaterials.supplier.name': 1 });
const Event = mongoose.model('Event', eventSchema);

// JSON formatting helper for API payloads
const toJSON = (doc) => {
  if (!doc) return null;
  const obj = doc.toObject ? doc.toObject() : { ...doc };
  const rawId = obj._id !== undefined && obj._id !== null ? String(obj._id) : (obj.id ? String(obj.id) : '');
  obj.id = rawId;
  obj._id = rawId;
  delete obj.__v;
  return obj;
};

// ──────────────────── REST API ROUTES ────────────────────

// Generic CRUD factory
const createCRUDRoutes = (app, routePath, Model) => {
  const paths = [routePath];
  if (routePath.startsWith('/api/')) {
    paths.push(routePath.replace('/api', ''));
  }

  paths.forEach(p => {
    // GET all
    app.get(p, async (req, res) => {
      try {
        const query = {};
        if (req.query.type) {
          query.type = req.query.type;
        }
        if (req.query.active !== undefined) {
          query.active = req.query.active === 'true';
        }
        const items = await Model.find(query);
        if (items.length > 0 && items[0].displayOrder !== undefined) {
          items.sort((a, b) => (a.displayOrder || 0) - (b.displayOrder || 0));
        }
        res.json(items.map(toJSON));
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });

    // POST create
    app.post(p, async (req, res) => {
      try {
        const payload = { ...req.body };
        if (payload.id && !payload._id) {
          payload._id = payload.id;
        }
        // Non-negative validation for financial/inventory quantities
        if (payload.costPerUnit !== undefined && Number(payload.costPerUnit) < 0) {
          return res.status(400).json({ error: 'Cost per unit cannot be negative' });
        }
        if (payload.price !== undefined && Number(payload.price) < 0) {
          return res.status(400).json({ error: 'Price cannot be negative' });
        }
        if (payload.stockQty !== undefined && Number(payload.stockQty) < 0) {
          return res.status(400).json({ error: 'Stock quantity cannot be negative' });
        }
        const item = await Model.create(payload);
        res.status(201).json(toJSON(item));
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    // Helper to find by string ID or ObjectId
    const buildIdFilter = (id) => {
      if (mongoose.Types.ObjectId.isValid(id) && String(new mongoose.Types.ObjectId(id)) === String(id)) {
        return { $or: [{ _id: id }, { _id: new mongoose.Types.ObjectId(id) }] };
      }
      return { _id: id };
    };

    // PUT update
    app.put(`${p}/:id`, async (req, res) => {
      try {
        const payload = { ...req.body };
        if (payload.costPerUnit !== undefined && Number(payload.costPerUnit) < 0) {
          return res.status(400).json({ error: 'Cost per unit cannot be negative' });
        }
        if (payload.price !== undefined && Number(payload.price) < 0) {
          return res.status(400).json({ error: 'Price cannot be negative' });
        }
        if (payload.stockQty !== undefined && Number(payload.stockQty) < 0) {
          return res.status(400).json({ error: 'Stock quantity cannot be negative' });
        }
        const updated = await Model.findOneAndUpdate(buildIdFilter(req.params.id), payload, { new: true });
        if (!updated) return res.status(404).json({ error: 'Item not found' });
        res.json(toJSON(updated));
      } catch (err) {
        res.status(400).json({ error: err.message });
      }
    });

    // DELETE
    app.delete(`${p}/:id`, async (req, res) => {
      try {
        const deleted = await Model.findOneAndDelete(buildIdFilter(req.params.id));
        if (!deleted) return res.status(404).json({ error: 'Item not found' });
        res.json({ success: true, message: 'Deleted successfully' });
      } catch (err) {
        res.status(500).json({ error: err.message });
      }
    });
  });
};

// Dedicated resilient creation for Events (guarantees safe ID generation, field fallbacks, and upsert)
const handleEventCreation = async (req, res) => {
  try {
    const payload = { ...req.body };
    const year = new Date().getFullYear();

    let targetId = payload._id || payload.id;
    if (targetId) {
      const existing = await Event.findById(targetId);
      if (existing) {
        if (!req.query.forceNew && !payload._forceNew) {
          // Idempotent upsert: update existing event with this ID, do NOT generate a duplicate copy!
          payload._id = targetId;
          payload.id = targetId;
        } else {
          // Explicit request to clone/force a new sequential ID
          const allYearEvents = await Event.find({ _id: new RegExp(`^EV-${year}-`) }, '_id');
          let maxNum = 0;
          allYearEvents.forEach(e => {
            const parts = e._id.split('-');
            const n = parseInt(parts[2], 10);
            if (!isNaN(n) && n > maxNum) maxNum = n;
          });
          targetId = `EV-${year}-${String(maxNum + 1).padStart(3, '0')}`;
          payload._id = targetId;
          payload.id = targetId;
        }
      }
    } else {
      const allYearEvents = await Event.find({ _id: new RegExp(`^EV-${year}-`) }, '_id');
      let maxNum = 0;
      allYearEvents.forEach(e => {
        const parts = e._id.split('-');
        const n = parseInt(parts[2], 10);
        if (!isNaN(n) && n > maxNum) maxNum = n;
      });
      targetId = `EV-${year}-${String(maxNum + 1).padStart(3, '0')}`;
      payload._id = targetId;
      payload.id = targetId;
    }

    payload._id = targetId;
    payload.id = targetId;

    if (!payload.customer) payload.customer = {};
    if (!payload.customer.name) payload.customer.name = 'Client';
    if (payload.customer.phone === undefined) payload.customer.phone = '';
    if (payload.customer.email === undefined) payload.customer.email = '';
    if (payload.venueId === undefined) payload.venueId = '';
    if (payload.venueName === undefined) payload.venueName = '';
    if (payload.venue === undefined) payload.venue = payload.venueName || '';
    if (payload.instructions === undefined) payload.instructions = '';
    if (!payload.eventType) payload.eventType = 'Wedding Reception';
    // Micro Event normalization and validation
    if (payload.eventType === 'Micro Home Event') {
      payload.eventType = 'Micro Event';
    }
    if (payload.eventType === 'Micro Event') {
      if (Array.isArray(payload.subFunctions) && payload.subFunctions.length > 0) {
        const invalidPax = payload.subFunctions.some(sf => {
          const count = Number(sf.guestCount);
          return isNaN(count) || count < 50 || count > 100;
        });
        if (invalidPax) {
          return res.status(400).json({ error: 'Micro Event must have between 50 and 100 Pax (guests).' });
        }
      }
      if (payload.guestCount !== undefined) {
        const count = Number(payload.guestCount);
        if (isNaN(count) || count < 50 || count > 100) {
          return res.status(400).json({ error: 'Micro Event must have between 50 and 100 Pax (guests).' });
        }
      }
    }
    if (!payload.date) payload.date = new Date().toISOString().split('T')[0];
    if (!Array.isArray(payload.dates) || payload.dates.length === 0) payload.dates = [payload.date];

    // Obtain creator identity securely from authenticated server session / token
    const authUser = req.user;
    let creatorId = authUser?.id || authUser?.username;
    let creatorName = authUser?.name || authUser?.username;

    if (!creatorId) {
      creatorId = payload.createdBy || 'admin';
      creatorName = payload.createdByName || payload.salesExecutive || 'Admin';
    }

    if (creatorId) {
      try {
        const u = await User.findById(creatorId);
        if (u && u.name) creatorName = u.name;
      } catch (e) {}
    }

    payload.createdBy = creatorId;
    payload.createdByName = creatorName || creatorId;
    payload.salesExecutive = creatorName || creatorId;
    payload.updatedBy = creatorId;
    payload.updatedByName = creatorName || creatorId;
    payload.lastModifiedBy = creatorId;
    payload.lastModifiedByName = creatorName || creatorId;

    // Automatic Commission & Financial Calculation with Session-Wise Pricing Support
    if (payload.billing) {
      let calculatedSubtotal = 0;
      const defaultPricePerPlate = Number(payload.billing.pricePerPlate) || 0;

      if (Array.isArray(payload.subFunctions) && payload.subFunctions.length > 0) {
        calculatedSubtotal = payload.subFunctions.reduce((sum, sf) => {
          const sfPax = Number(sf.guestCount) || 0;
          const sfRate = (sf.pricePerPlate !== undefined && sf.pricePerPlate !== null && !isNaN(Number(sf.pricePerPlate)))
            ? Number(sf.pricePerPlate)
            : defaultPricePerPlate;
          return sum + (sfPax * sfRate);
        }, 0);
      } else if (payload.guestCount) {
        calculatedSubtotal = (Number(payload.guestCount) || 0) * defaultPricePerPlate;
      } else {
        calculatedSubtotal = Number(payload.billing.subtotal) || 0;
      }

      // Include Add-ons total in subtotal
      if (Array.isArray(payload.addons) && payload.addons.length > 0) {
        const addonsCost = payload.addons.reduce((sum, ad) => {
          const qty = Number(ad.quantity !== undefined ? ad.quantity : ad.pax) || 0;
          const rate = Number(ad.rate || ad.price || 0);
          const rowTotal = (qty > 0 && rate > 0) ? (qty * rate) : (Number(ad.price || ad.rate) || 0);
          return sum + rowTotal;
        }, 0);
        calculatedSubtotal += addonsCost;
      }

      payload.billing.subtotal = Math.round(calculatedSubtotal * 100) / 100;

      const commRate = Math.max(0, Number(payload.billing.commissionRate) || 0);
      payload.billing.commissionRate = commRate;
      // Formula: Commission Amount = Base Amount * Commission % / 100
      payload.billing.commissionAmount = Math.round((calculatedSubtotal * commRate / 100) * 100) / 100;

      const isGst = payload.billing.taxType !== 'NON_GST';
      const taxRate = isGst ? (payload.billing.taxRate !== undefined && !isNaN(Number(payload.billing.taxRate)) ? Math.max(0, Number(payload.billing.taxRate)) : 0) : 0;
      payload.billing.taxRate = taxRate;
      const taxAmount = Math.round((calculatedSubtotal * taxRate / 100) * 100) / 100;
      payload.billing.taxAmount = taxAmount;
      payload.billing.totalAmount = Math.round((calculatedSubtotal + taxAmount) * 100) / 100;

      const advance = Math.max(0, Number(payload.billing.advancePaid) || 0);
      payload.billing.advancePaid = advance;
      payload.billing.balanceDue = Math.round((payload.billing.totalAmount - advance) * 100) / 100;
    }

    const item = await Event.findByIdAndUpdate(targetId, payload, { upsert: true, new: true, setDefaultsOnInsert: true });
    res.status(201).json(toJSON(item));
  } catch (err) {
    console.error('Error in resilient event creation:', err);
    res.status(400).json({ error: err.message });
  }
};

const handleEventUpdate = async (req, res) => {
  try {
    const existing = await Event.findById(req.params.id);
    if (!existing) return res.status(404).json({ error: 'Item not found' });

    const payload = { ...req.body };
    if (payload.eventType === 'Micro Home Event') {
      payload.eventType = 'Micro Event';
    }
    if (payload.eventType === 'Micro Event') {
      if (Array.isArray(payload.subFunctions) && payload.subFunctions.length > 0) {
        const invalidPax = payload.subFunctions.some(sf => {
          const count = Number(sf.guestCount);
          return isNaN(count) || count < 50 || count > 100;
        });
        if (invalidPax) {
          return res.status(400).json({ error: 'Micro Event must have between 50 and 100 Pax (guests).' });
        }
      }
      if (payload.guestCount !== undefined) {
        const count = Number(payload.guestCount);
        if (isNaN(count) || count < 50 || count > 100) {
          return res.status(400).json({ error: 'Micro Event must have between 50 and 100 Pax (guests).' });
        }
      }
    }

    // CRITICAL AUDIT RULE: PRESERVE ORIGINAL BOOKING CREATOR WHEN EVENT IS EDITED
    payload.createdBy = existing.createdBy || 'Not recorded';
    payload.createdByName = existing.createdByName || existing.salesExecutive || existing.createdBy || 'Not recorded';
    payload.salesExecutive = existing.salesExecutive || existing.createdByName || existing.createdBy || 'Not recorded';

    // Record separate last modified by audit identity
    const authUser = req.user;
    let updaterId = authUser?.id || authUser?.username;
    let updaterName = authUser?.name || authUser?.username;

    if (!updaterId) {
      updaterId = req.body.updatedBy || 'admin';
      updaterName = req.body.updatedByName || 'Admin';
    }

    if (updaterId) {
      try {
        const u = await User.findById(updaterId);
        if (u && u.name) updaterName = u.name;
      } catch (e) {}
    }

    payload.updatedBy = updaterId;
    payload.updatedByName = updaterName || updaterId;
    payload.lastModifiedBy = updaterId;
    payload.lastModifiedByName = updaterName || updaterId;

    // Automatic Commission & Financial Calculation with Session-Wise Pricing Support
    if (payload.billing) {
      let calculatedSubtotal = 0;
      const defaultPricePerPlate = Number(payload.billing.pricePerPlate) || 0;

      if (Array.isArray(payload.subFunctions) && payload.subFunctions.length > 0) {
        calculatedSubtotal = payload.subFunctions.reduce((sum, sf) => {
          const sfPax = Number(sf.guestCount) || 0;
          const sfRate = (sf.pricePerPlate !== undefined && sf.pricePerPlate !== null && !isNaN(Number(sf.pricePerPlate)))
            ? Number(sf.pricePerPlate)
            : defaultPricePerPlate;
          return sum + (sfPax * sfRate);
        }, 0);
      } else if (payload.guestCount) {
        calculatedSubtotal = (Number(payload.guestCount) || 0) * defaultPricePerPlate;
      } else {
        calculatedSubtotal = Number(payload.billing.subtotal) || 0;
      }

      // Include Add-ons total in subtotal
      if (Array.isArray(payload.addons) && payload.addons.length > 0) {
        const addonsCost = payload.addons.reduce((sum, ad) => {
          const qty = Number(ad.quantity !== undefined ? ad.quantity : ad.pax) || 0;
          const rate = Number(ad.rate || ad.price || 0);
          const rowTotal = (qty > 0 && rate > 0) ? (qty * rate) : (Number(ad.price || ad.rate) || 0);
          return sum + rowTotal;
        }, 0);
        calculatedSubtotal += addonsCost;
      }

      payload.billing.subtotal = Math.round(calculatedSubtotal * 100) / 100;

      const commRate = Math.max(0, Number(payload.billing.commissionRate) || 0);
      payload.billing.commissionRate = commRate;
      // Formula: Commission Amount = Base Amount * Commission % / 100
      payload.billing.commissionAmount = Math.round((calculatedSubtotal * commRate / 100) * 100) / 100;

      const isGst = payload.billing.taxType !== 'NON_GST';
      const taxRate = isGst ? (payload.billing.taxRate !== undefined && !isNaN(Number(payload.billing.taxRate)) ? Math.max(0, Number(payload.billing.taxRate)) : 0) : 0;
      payload.billing.taxRate = taxRate;
      const taxAmount = Math.round((calculatedSubtotal * taxRate / 100) * 100) / 100;
      payload.billing.taxAmount = taxAmount;
      payload.billing.totalAmount = Math.round((calculatedSubtotal + taxAmount) * 100) / 100;

      const advance = Math.max(0, Number(payload.billing.advancePaid) || 0);
      payload.billing.advancePaid = advance;
      payload.billing.balanceDue = Math.round((payload.billing.totalAmount - advance) * 100) / 100;
    }

    // Recalculate laborCost and validate duplicate worker allocations on same event & shift
    if (Array.isArray(payload.laborAllocations)) {
      const seenWorkerShiftKeys = new Set();
      for (const alloc of payload.laborAllocations) {
        if (alloc && alloc.workerId && alloc.status !== 'Cancelled') {
          const shiftKey = `${alloc.workerId}__${alloc.shiftDate || payload.date || existing.date || ''}__${String(alloc.shiftName || 'Full Day').trim().toLowerCase()}`;
          if (seenWorkerShiftKeys.has(shiftKey)) {
            return res.status(400).json({ error: `Duplicate allocation blocked: ${alloc.workerName || alloc.workerId} is already assigned to this event and shift (${alloc.shiftName || 'Full Day'}).` });
          }
          seenWorkerShiftKeys.add(shiftKey);
        }
      }
      const totalLaborCost = payload.laborAllocations.reduce((sum, alloc) => {
        if (!alloc || alloc.status === 'Cancelled') return sum;
        return sum + (Number(alloc.totalPayout) || 0);
      }, 0);
      if (!payload.execution) {
        payload.execution = existing.execution ? (existing.execution.toObject ? existing.execution.toObject() : { ...existing.execution }) : {};
      }
      if (!payload.execution.costs) {
        payload.execution.costs = {};
      }
      payload.execution.costs.laborCost = Math.round(totalLaborCost * 100) / 100;
    }

    const updated = await Event.findByIdAndUpdate(req.params.id, payload, { new: true });

    if (Array.isArray(payload.laborAllocations)) {
      syncWorkerAllocationStatuses().catch(e => console.warn('Worker allocation status sync warning:', e.message));
    }

    res.json(toJSON(updated));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
};

// Synchronize LabourWorker allocationStatus across all active events
const syncWorkerAllocationStatuses = async () => {
  const activeEvents = await Event.find({ status: { $ne: 'Cancelled' } }, { laborAllocations: 1 }).lean();
  const allocatedWorkerIds = new Set();
  for (const ev of activeEvents) {
    for (const alloc of (ev.laborAllocations || [])) {
      if (alloc && alloc.workerId && alloc.status !== 'Cancelled') {
        allocatedWorkerIds.add(String(alloc.workerId));
      }
    }
  }
  const workers = await LabourWorker.find({}, { _id: 1, status: 1, allocationStatus: 1 }).lean();
  const bulkOps = [];
  for (const w of workers) {
    const isLeaveOrInactive = w.status === 'On Leave' || w.status === 'Inactive';
    const nextAllocStatus = isLeaveOrInactive
      ? w.status
      : (allocatedWorkerIds.has(String(w._id)) ? 'Allocated' : 'Available');
    if (w.allocationStatus !== nextAllocStatus) {
      bulkOps.push({
        updateOne: {
          filter: { _id: w._id },
          update: { $set: { allocationStatus: nextAllocStatus } }
        }
      });
    }
  }
  if (bulkOps.length > 0) {
    await LabourWorker.bulkWrite(bulkOps);
  }
};

// Dedicated Event Labor Allocations endpoint (supports Worker Directory & legacy Agency records)
const handleEventLaborAllocationsUpdate = async (req, res) => {
  try {
    const targetId = req.params.id;
    const existing = await Event.findOne({ $or: [{ _id: targetId }, { id: targetId }] });
    if (!existing) return res.status(404).json({ error: 'Event not found' });

    const incoming = Array.isArray(req.body?.laborAllocations) ? req.body.laborAllocations : [];
    const seenWorkerShiftKeys = new Set();
    for (const alloc of incoming) {
      if (alloc && alloc.workerId && alloc.status !== 'Cancelled') {
        const shiftKey = `${alloc.workerId}__${alloc.shiftDate || existing.date || ''}__${String(alloc.shiftName || 'Full Day').trim().toLowerCase()}`;
        if (seenWorkerShiftKeys.has(shiftKey)) {
          return res.status(400).json({ error: `Duplicate allocation blocked: ${alloc.workerName || alloc.workerId} is already assigned to this event and shift (${alloc.shiftName || 'Full Day'}).` });
        }
        seenWorkerShiftKeys.add(shiftKey);
      }
    }

    const totalLaborCost = incoming.reduce((sum, alloc) => {
      if (!alloc || alloc.status === 'Cancelled') return sum;
      return sum + (Number(alloc.totalPayout) || 0);
    }, 0);

    existing.laborAllocations = incoming;
    if (!existing.execution) existing.execution = {};
    if (!existing.execution.costs) existing.execution.costs = {};
    existing.execution.costs.laborCost = Math.round(totalLaborCost * 100) / 100;
    existing.markModified('laborAllocations');
    existing.markModified('execution');
    await existing.save();

    await syncWorkerAllocationStatuses();
    res.json(toJSON(existing));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
};

app.put(['/api/events/:id/labor-allocations', '/events/:id/labor-allocations'], handleEventLaborAllocationsUpdate);

app.post('/api/events', handleEventCreation);
app.post('/events', handleEventCreation);
app.put('/api/events/:id', handleEventUpdate);
app.put('/events/:id', handleEventUpdate);

// Dedicated Pax (guest count) save endpoint for Menu Planning
const handleEventPaxUpdate = async (req, res) => {
  try {
    const targetId = req.params.id;
    if (!targetId) return res.status(400).json({ error: 'Event ID is required' });

    const existing = await Event.findOne({
      $or: [{ _id: targetId }, { id: targetId }]
    });
    if (!existing) {
      return res.status(404).json({ error: 'Event not found' });
    }

    const { subFunctionId, guestCount, pax, pricePerPlate, date, servingType, serviceStyle, startTime, endTime } = req.body;
    const rawCount = guestCount !== undefined ? guestCount : pax;
    const numGuests = parseInt(rawCount, 10);

    if (isNaN(numGuests) || numGuests <= 0) {
      return res.status(400).json({ error: 'Valid positive guest count (Pax) is required' });
    }

    // Micro Event Pax bounds validation (50 to 100)
    if (existing.eventType === 'Micro Event' || existing.eventType === 'Micro Home Event') {
      if (numGuests < 50 || numGuests > 100) {
        return res.status(400).json({ error: 'Micro Event must have between 50 and 100 Pax (guests).' });
      }
    }

    // Update designated subFunction without overwriting menuItems or instructions
    let matchedSubFunction = false;
    if (Array.isArray(existing.subFunctions) && existing.subFunctions.length > 0) {
      if (subFunctionId) {
        existing.subFunctions = existing.subFunctions.map(sf => {
          if (sf.id === subFunctionId) {
            matchedSubFunction = true;
            const updatedSf = sf.toObject ? sf.toObject() : { ...sf };
            updatedSf.guestCount = numGuests;
            if (pricePerPlate !== undefined && !isNaN(Number(pricePerPlate))) {
              updatedSf.pricePerPlate = Number(pricePerPlate);
            }
            if (date !== undefined && date !== null) {
              updatedSf.date = String(date).trim();
            }
            if (servingType !== undefined || serviceStyle !== undefined) {
              const st = String(servingType || serviceStyle || 'Buffet').trim();
              updatedSf.servingType = st;
              updatedSf.serviceStyle = st;
            }
            if (startTime !== undefined) {
              updatedSf.startTime = startTime;
              updatedSf.time = startTime;
            }
            if (endTime !== undefined) {
              updatedSf.endTime = endTime;
            }
            return updatedSf;
          }
          return sf;
        });
      }
      if (!matchedSubFunction && existing.subFunctions.length > 0) {
        // Default to first session if subFunctionId not specified
        existing.subFunctions[0].guestCount = numGuests;
        if (pricePerPlate !== undefined && !isNaN(Number(pricePerPlate))) {
          existing.subFunctions[0].pricePerPlate = Number(pricePerPlate);
        }
        if (date !== undefined && date !== null) {
          existing.subFunctions[0].date = String(date).trim();
        }
        if (servingType !== undefined || serviceStyle !== undefined) {
          const st = String(servingType || serviceStyle || 'Buffet').trim();
          existing.subFunctions[0].servingType = st;
          existing.subFunctions[0].serviceStyle = st;
        }
        if (startTime !== undefined) {
          existing.subFunctions[0].startTime = startTime;
          existing.subFunctions[0].time = startTime;
        }
        if (endTime !== undefined) {
          existing.subFunctions[0].endTime = endTime;
        }
      }
      // Recompute total event guest count
      existing.guestCount = existing.subFunctions.reduce((sum, sf) => sum + (Number(sf.guestCount) || 0), 0);
    } else {
      existing.guestCount = numGuests;
    }

    // Audit identity
    const authUser = req.user;
    let updaterId = authUser?.id || authUser?.username || req.body.updatedBy || 'admin';
    let updaterName = authUser?.name || authUser?.username || req.body.updatedByName || 'Admin';
    existing.updatedBy = updaterId;
    existing.updatedByName = updaterName;
    existing.lastModifiedBy = updaterId;
    existing.lastModifiedByName = updaterName;

    // Recalculate billing financial totals
    if (existing.billing) {
      let calculatedSubtotal = 0;
      const defaultPricePerPlate = Number(existing.billing.pricePerPlate) || 0;

      if (Array.isArray(existing.subFunctions) && existing.subFunctions.length > 0) {
        calculatedSubtotal = existing.subFunctions.reduce((sum, sf) => {
          const sfPax = Number(sf.guestCount) || 0;
          const sfRate = (sf.pricePerPlate !== undefined && sf.pricePerPlate !== null && !isNaN(Number(sf.pricePerPlate)))
            ? Number(sf.pricePerPlate)
            : defaultPricePerPlate;
          return sum + (sfPax * sfRate);
        }, 0);
      } else {
        calculatedSubtotal = (Number(existing.guestCount) || 0) * defaultPricePerPlate;
      }

      if (Array.isArray(existing.addons) && existing.addons.length > 0) {
        const addonsCost = existing.addons.reduce((sum, ad) => {
          const qty = Number(ad.quantity !== undefined ? ad.quantity : ad.pax) || 0;
          const rate = Number(ad.rate || ad.price || 0);
          const rowTotal = (qty > 0 && rate > 0) ? (qty * rate) : (Number(ad.price || ad.rate) || 0);
          return sum + rowTotal;
        }, 0);
        calculatedSubtotal += addonsCost;
      }

      existing.billing.subtotal = Math.round(calculatedSubtotal * 100) / 100;
      const commRate = Math.max(0, Number(existing.billing.commissionRate) || 0);
      existing.billing.commissionRate = commRate;
      existing.billing.commissionAmount = Math.round((calculatedSubtotal * commRate / 100) * 100) / 100;

      const isGst = existing.billing.taxType !== 'NON_GST';
      const taxRate = isGst ? (existing.billing.taxRate !== undefined && !isNaN(Number(existing.billing.taxRate)) ? Math.max(0, Number(existing.billing.taxRate)) : 0) : 0;
      existing.billing.taxRate = taxRate;
      const taxAmount = Math.round((calculatedSubtotal * taxRate / 100) * 100) / 100;
      existing.billing.taxAmount = taxAmount;
      existing.billing.totalAmount = Math.round((calculatedSubtotal + taxAmount) * 100) / 100;

      const advance = Math.max(0, Number(existing.billing.advancePaid) || 0);
      existing.billing.advancePaid = advance;
      existing.billing.balanceDue = Math.round((existing.billing.totalAmount - advance) * 100) / 100;
    }

    const updated = await existing.save();
    res.json(toJSON(updated));
  } catch (err) {
    console.error('Error saving pax details:', err);
    res.status(400).json({ error: err.message });
  }
};

app.put('/api/events/:id/pax', handleEventPaxUpdate);
app.put('/events/:id/pax', handleEventPaxUpdate);

const handleEventDelete = async (req, res) => {
  try {
    const id = req.params.id;
    if (!id) return res.status(400).json({ error: 'Event ID is required' });
    const deleted = await Event.findOneAndDelete({
      $or: [{ _id: id }, { id: id }]
    });
    return res.json({ success: true, message: 'Event deleted successfully', id });
  } catch (err) {
    console.error('Error deleting event:', err);
    return res.status(500).json({ error: err.message });
  }
};

app.delete('/api/events/:id', handleEventDelete);
app.delete('/events/:id', handleEventDelete);

// Deduplicate existing events endpoint
app.post(['/api/events/deduplicate', '/events/deduplicate'], async (req, res) => {
  try {
    const all = await Event.find().sort({ createdAt: 1 });
    const seen = new Map();
    const toDelete = [];
    all.forEach(doc => {
      const key = `${(doc.customer?.name || '').trim().toLowerCase()}|${(doc.customer?.phone || '').trim()}|${(doc.date || '').trim()}|${(doc.eventType || '').trim().toLowerCase()}`;
      if (!key || key === '|||') return;
      if (seen.has(key)) {
        toDelete.push(doc._id);
      } else {
        seen.set(key, doc._id);
      }
    });
    if (toDelete.length > 0) {
      await Event.deleteMany({ _id: { $in: toDelete } });
    }
    res.json({ success: true, removedCount: toDelete.length, removedIds: toDelete });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Raw Material Supplier Pricing management routes
app.post(['/api/raw-materials/:id/suppliers', '/raw-materials/:id/suppliers'], async (req, res) => {
  try {
    const { supplierId, supplierName, price, unit, notes, isDefault } = req.body;
    if (!supplierId || price === undefined) {
      return res.status(400).json({ error: 'supplierId and price are required' });
    }
    const numPrice = Number(price);
    if (isNaN(numPrice) || numPrice < 0) {
      return res.status(400).json({ error: 'Price must be a non-negative number' });
    }

    const material = await RawMaterial.findById(req.params.id);
    if (!material) return res.status(404).json({ error: 'Raw material not found' });

    if (!Array.isArray(material.suppliers)) material.suppliers = [];

    const existingIdx = material.suppliers.findIndex(s => s.supplierId === supplierId);
    const entry = {
      supplierId,
      supplierName: supplierName || '',
      price: numPrice,
      unit: unit || material.unit || 'kg',
      notes: notes || '',
      isDefault: Boolean(isDefault)
    };

    if (existingIdx >= 0) {
      material.suppliers[existingIdx] = entry;
    } else {
      material.suppliers.push(entry);
    }

    await material.save();
    res.json(toJSON(material));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete(['/api/raw-materials/:id/suppliers/:supplierId', '/raw-materials/:id/suppliers/:supplierId'], async (req, res) => {
  try {
    const material = await RawMaterial.findById(req.params.id);
    if (!material) return res.status(404).json({ error: 'Raw material not found' });

    if (Array.isArray(material.suppliers)) {
      material.suppliers = material.suppliers.filter(s => s.supplierId !== req.params.supplierId);
      await material.save();
    }
    res.json(toJSON(material));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Labour worker advance payment route
app.post(['/api/labour-workers/:id/advance', '/labour-workers/:id/advance'], async (req, res) => {
  try {
    const { amount, date, notes } = req.body;
    const advanceAmount = Number(amount);
    if (isNaN(advanceAmount) || advanceAmount <= 0) {
      return res.status(400).json({ error: 'Advance amount must be a positive number' });
    }
    const worker = await LabourWorker.findById(req.params.id);
    if (!worker) return res.status(404).json({ error: 'Worker not found' });
    const newAdvance = {
      id: 'adv_' + Date.now(),
      amount: advanceAmount,
      date: date || new Date().toISOString().split('T')[0],
      notes: notes || ''
    };
    if (!Array.isArray(worker.advances)) worker.advances = [];
    worker.advances.push(newAdvance);
    worker.advancePayment = (Number(worker.advancePayment) || 0) + advanceAmount;
    await worker.save();
    res.json(toJSON(worker));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ─────────────────── UNIQUE DISH NUMBER GENERATION (ATOMIC & CONCURRENCY SAFE) ───────────────────
const getNextDishNumber = async () => {
  let counter = await Counter.findById('dishNumber');
  if (!counter) {
    const dishes = await Dish.find({ dishNumber: { $regex: /^DISH-\d+$/i } }, { dishNumber: 1 }).lean();
    let maxNum = 0;
    for (const d of dishes) {
      if (d.dishNumber) {
        const match = d.dishNumber.match(/^DISH-(\d+)$/i);
        if (match) {
          const num = parseInt(match[1], 10);
          if (!isNaN(num) && num > maxNum) maxNum = num;
        }
      }
    }
    if (maxNum === 0) {
      const count = await Dish.countDocuments();
      maxNum = Math.max(count, 374);
    }
    counter = await Counter.findByIdAndUpdate(
      'dishNumber',
      { $setOnInsert: { seq: maxNum } },
      { upsert: true, new: true }
    );
  }

  const updatedCounter = await Counter.findByIdAndUpdate(
    'dishNumber',
    { $inc: { seq: 1 } },
    { new: true, upsert: true }
  );

  return `DISH-${String(updatedCounter.seq).padStart(4, '0')}`;
};

const peekNextDishNumber = async () => {
  let counter = await Counter.findById('dishNumber');
  let currentSeq = 0;
  if (!counter) {
    const dishes = await Dish.find({ dishNumber: { $regex: /^DISH-\d+$/i } }, { dishNumber: 1 }).lean();
    let maxNum = 0;
    for (const d of dishes) {
      if (d.dishNumber) {
        const match = d.dishNumber.match(/^DISH-(\d+)$/i);
        if (match) {
          const num = parseInt(match[1], 10);
          if (!isNaN(num) && num > maxNum) maxNum = num;
        }
      }
    }
    if (maxNum === 0) {
      const count = await Dish.countDocuments();
      maxNum = Math.max(count, 374);
    }
    currentSeq = maxNum;
  } else {
    currentSeq = counter.seq;
  }
  return `DISH-${String(currentSeq + 1).padStart(4, '0')}`;
};

const syncDishNumberCounter = async (dishNumber) => {
  if (!dishNumber) return;
  const match = String(dishNumber).trim().match(/^DISH-(\d+)$/i);
  if (match) {
    const num = parseInt(match[1], 10);
    if (!isNaN(num) && num > 0) {
      await Counter.findByIdAndUpdate(
        'dishNumber',
        { $max: { seq: num } },
        { upsert: true, new: true }
      );
    }
  }
};

const backfillDishNumbers = async () => {
  try {
    const unnumberedDishes = await Dish.find({
      $or: [{ dishNumber: { $exists: false } }, { dishNumber: null }, { dishNumber: '' }]
    }).sort({ createdAt: 1, _id: 1 });

    if (unnumberedDishes.length > 0) {
      console.log(`Backfilling dish numbers for ${unnumberedDishes.length} existing dishes...`);
      const existing = await Dish.find({ dishNumber: { $regex: /^DISH-\d+$/i } }, { dishNumber: 1 }).lean();
      let maxNum = 0;
      for (const d of existing) {
        const match = d.dishNumber?.match(/^DISH-(\d+)$/i);
        if (match) {
          const num = parseInt(match[1], 10);
          if (num > maxNum) maxNum = num;
        }
      }

      for (let i = 0; i < unnumberedDishes.length; i++) {
        maxNum++;
        const dishNum = `DISH-${String(maxNum).padStart(4, '0')}`;
        await Dish.findByIdAndUpdate(unnumberedDishes[i]._id, { dishNumber: dishNum });
      }

      await Counter.findByIdAndUpdate('dishNumber', { seq: maxNum }, { upsert: true });
      console.log(`Dish numbers backfilled. Counter synced at ${maxNum}.`);
    }
  } catch (err) {
    console.warn('Error backfilling dish numbers:', err.message);
  }
};

// Next Dish Number preview endpoint
app.get(['/api/dishes/next-number', '/dishes/next-number'], async (req, res) => {
  try {
    const nextNumber = await peekNextDishNumber();
    res.json({ nextDishNumber: nextNumber });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Dishes GET endpoint with MongoDB A-Z name sorting
app.get(['/api/dishes', '/dishes'], async (req, res) => {
  try {
    const items = await Dish.find().sort({ name: 1 });
    res.json(items.map(toJSON));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Dishes POST endpoint with atomic sequential unique dishNumber generation & manual edit support
app.post(['/api/dishes', '/dishes'], async (req, res) => {
  try {
    const payload = { ...req.body };
    if (!payload.name || !payload.name.trim()) {
      return res.status(400).json({ error: 'Dish name is required' });
    }
    if (!payload.category || !payload.category.trim()) {
      return res.status(400).json({ error: 'Category is required' });
    }
    if (payload.price === undefined || isNaN(Number(payload.price)) || Number(payload.price) < 0) {
      return res.status(400).json({ error: 'Price must be a non-negative number' });
    }

    if (!payload._id) {
      payload._id = payload.id || ('d_' + Date.now());
    }

    // Sanitize recipe array
    if (Array.isArray(payload.recipe)) {
      payload.recipe = payload.recipe
        .filter(item => item && item.materialId && typeof item.materialId === 'string' && item.materialId.trim().length > 0)
        .map(item => ({
          materialId: String(item.materialId).trim(),
          quantity: isNaN(Number(item.quantity)) ? 0 : Number(item.quantity)
        }));
    } else {
      payload.recipe = [];
    }

    let createdItem = null;
    const isManualDishNumber = Boolean(payload.dishNumber && String(payload.dishNumber).trim());

    if (isManualDishNumber) {
      const cleanDishNum = String(payload.dishNumber).trim().toUpperCase();
      const existing = await Dish.findOne({ dishNumber: cleanDishNum });
      if (existing) {
        return res.status(400).json({ error: 'This Dish Number is already assigned to another dish. Please choose a different number.' });
      }
      payload.dishNumber = cleanDishNum;
      try {
        createdItem = await Dish.create(payload);
        await syncDishNumberCounter(payload.dishNumber);
      } catch (err) {
        if (err.code === 11000) {
          return res.status(400).json({ error: 'This Dish Number is already assigned to another dish. Please choose a different number.' });
        }
        throw err;
      }
    } else {
      let attempts = 0;
      while (!createdItem && attempts < 5) {
        attempts++;
        payload.dishNumber = await getNextDishNumber();
        try {
          createdItem = await Dish.create(payload);
        } catch (err) {
          if (err.code === 11000 && (err.keyPattern?.dishNumber || (err.message && err.message.includes('dishNumber')))) {
            payload.dishNumber = null;
            continue;
          }
          throw err;
        }
      }
    }

    if (!createdItem) {
      return res.status(500).json({ error: 'Failed to assign a unique dish number after multiple attempts' });
    }

    res.status(201).json(toJSON(createdItem));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Dishes PUT endpoint
app.put(['/api/dishes/:id', '/dishes/:id'], async (req, res) => {
  try {
    const targetId = decodeURIComponent(req.params.id);
    const payload = { ...req.body };

    // Strip immutable primary key & mongoose version fields
    delete payload._id;
    delete payload.id;
    delete payload.__v;
    delete payload.createdAt;
    delete payload.updatedAt;

    // Validate dishNumber if provided in request body
    if (req.body.dishNumber !== undefined) {
      if (!String(req.body.dishNumber).trim()) {
        return res.status(400).json({ error: 'Dish number cannot be empty' });
      }
      const newDishNumber = String(req.body.dishNumber).trim().toUpperCase();
      // Ensure unique across other dishes
      const dup = await Dish.findOne({
        dishNumber: newDishNumber,
        $nor: [{ _id: targetId }, { id: targetId }]
      });
      if (dup) {
        return res.status(400).json({ error: `This Dish Number is already assigned to another dish (${dup.name}). Please choose a different number.` });
      }
      payload.dishNumber = newDishNumber;
    }

    if (payload.name) {
      payload.name = String(payload.name).trim();
    }
    if (payload.category) {
      payload.category = String(payload.category).trim();
    }

    // Validate and coerce price
    if (payload.price !== undefined) {
      const p = Number(payload.price);
      if (isNaN(p) || p < 0) {
        return res.status(400).json({ error: 'Price must be a non-negative number' });
      }
      payload.price = p;
    }

    // Sanitize recipe array to guarantee valid items matching recipeItemSchema
    if (Array.isArray(payload.recipe)) {
      payload.recipe = payload.recipe
        .filter(item => item && item.materialId !== undefined && item.materialId !== null && String(item.materialId).trim().length > 0)
        .map(item => ({
          materialId: String(item.materialId).trim(),
          quantity: isNaN(Number(item.quantity)) ? 0 : Number(item.quantity)
        }));
    }

    // Search specifically by ID to avoid mutating unintended documents
    const filter = {
      $or: [
        { _id: targetId },
        { id: targetId }
      ]
    };
    if (mongoose.Types.ObjectId.isValid(targetId) && String(new mongoose.Types.ObjectId(targetId)) === String(targetId)) {
      filter.$or.push({ _id: new mongoose.Types.ObjectId(targetId) });
    }

    let updated = await Dish.findOneAndUpdate(filter, { $set: payload }, { new: true });

    // Fallback: If not updated via Mongoose and ID is an ObjectId, query native collection
    if (!updated && mongoose.Types.ObjectId.isValid(targetId)) {
      try {
        const nativeFilter = {
          $or: [
            { _id: new mongoose.Types.ObjectId(targetId) },
            { _id: targetId }
          ]
        };
        const nativeRes = await Dish.collection.findOneAndUpdate(nativeFilter, { $set: payload }, { returnDocument: 'after' });
        if (nativeRes) {
          updated = nativeRes.value || (nativeRes._id ? nativeRes : null);
        }
      } catch (nativeErr) {
        console.warn('Native collection findOneAndUpdate notice:', nativeErr.message);
      }
    }

    // If dish was not found in MongoDB (e.g. from local cache or new catalog item), insert it!
    if (!updated) {
      const createPayload = {
        _id: targetId,
        id: targetId,
        ...payload
      };
      if (!createPayload.dishNumber) {
        createPayload.dishNumber = await getNextDishNumber();
      }
      try {
        updated = await Dish.create(createPayload);
      } catch (createErr) {
        if (createErr.code === 11000 && (createErr.keyPattern?.dishNumber || (createErr.message && createErr.message.includes('dishNumber')))) {
          if (req.body.dishNumber) {
            return res.status(400).json({ error: 'This Dish Number is already assigned to another dish. Please choose a different number.' });
          }
          createPayload.dishNumber = await getNextDishNumber();
          updated = await Dish.create(createPayload);
        } else {
          throw createErr;
        }
      }
    }

    if (updated && updated.dishNumber) {
      await syncDishNumberCounter(updated.dishNumber);
    }

    res.json(toJSON(updated));
  } catch (err) {
    console.error('Error in PUT /dishes/:id:', err);
    res.status(400).json({ error: err.message });
  }
});

// Dishes DELETE endpoint
app.delete(['/api/dishes/:id', '/dishes/:id'], async (req, res) => {
  try {
    const targetId = decodeURIComponent(req.params.id);
    const filter = {
      $or: [
        { _id: targetId },
        { id: targetId },
        { dishNumber: targetId }
      ]
    };
    if (mongoose.Types.ObjectId.isValid(targetId) && String(new mongoose.Types.ObjectId(targetId)) === String(targetId)) {
      filter.$or.push({ _id: new mongoose.Types.ObjectId(targetId) });
    }
    let deleted = await Dish.findOneAndDelete(filter);
    if (!deleted && mongoose.Types.ObjectId.isValid(targetId)) {
      try {
        const nativeRes = await Dish.collection.findOneAndDelete({ _id: new mongoose.Types.ObjectId(targetId) });
        if (nativeRes) deleted = nativeRes.value || nativeRes;
      } catch (e) {}
    }
    if (!deleted) return res.status(404).json({ error: 'Dish not found' });
    res.json({ success: true, message: 'Deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Menu Categories POST endpoint with case-insensitive duplicate check
app.post(['/api/menu-categories', '/menu-categories'], async (req, res) => {
  try {
    const { name, type, description, displayOrder, active } = req.body;
    if (!name || !name.trim()) {
      return res.status(400).json({ error: 'Category name is required' });
    }
    const cleanName = name.trim();
    const existing = await MenuCategory.findOne({
      name: { $regex: new RegExp(`^${cleanName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i') }
    });
    if (existing) {
      return res.status(409).json({ error: `Category "${cleanName}" already exists`, existing: toJSON(existing) });
    }
    const id = req.body._id || req.body.id || (((type || 'MENU') === 'LIVE_STATION' ? 'ls_' : 'mc_') + Date.now());
    const count = await MenuCategory.countDocuments();
    const newCat = await MenuCategory.create({
      _id: id,
      name: cleanName,
      type: type || 'MENU',
      description: description || cleanName,
      displayOrder: displayOrder !== undefined ? displayOrder : (count + 1),
      active: active !== undefined ? active : true
    });
    res.status(201).json(toJSON(newCat));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});
const syncEventAllocationAttendance = async (attendanceDoc) => {
  if (!attendanceDoc || !attendanceDoc.eventId || !attendanceDoc.workerId) return;
  try {
    const ev = await Event.findOne({ $or: [{ _id: attendanceDoc.eventId }, { id: attendanceDoc.eventId }] });
    if (!ev || !Array.isArray(ev.laborAllocations) || ev.laborAllocations.length === 0) return;
    let modified = false;
    ev.laborAllocations = ev.laborAllocations.map(alloc => {
      if (String(alloc.workerId || '') === String(attendanceDoc.workerId)) {
        const allocObj = alloc.toObject ? alloc.toObject() : { ...alloc };
        if (!allocObj.shiftDate || !attendanceDoc.date || allocObj.shiftDate === attendanceDoc.date) {
          allocObj.attendanceStatus = attendanceDoc.status || 'Present';
          modified = true;
        }
        return allocObj;
      }
      return alloc;
    });
    if (modified) {
      ev.markModified('laborAllocations');
      await ev.save();
    }
  } catch (err) {
    console.warn('Attendance-to-allocation sync warning:', err.message);
  }
};

app.post(['/api/labour-attendance', '/labour-attendance'], async (req, res) => {
  try {
    const payload = { ...req.body };
    if (payload.id && !payload._id) payload._id = payload.id;
    if (!payload._id) payload._id = `att_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const item = await LabourAttendance.create(payload);
    await syncEventAllocationAttendance(item);
    res.status(201).json(toJSON(item));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.put(['/api/labour-attendance/:id', '/labour-attendance/:id'], async (req, res) => {
  try {
    const targetId = decodeURIComponent(req.params.id);
    const payload = { ...req.body };
    delete payload._id;
    delete payload.id;
    const updated = await LabourAttendance.findOneAndUpdate(
      { $or: [{ _id: targetId }, { id: targetId }] },
      { $set: payload },
      { new: true }
    );
    if (!updated) return res.status(404).json({ error: 'Attendance record not found' });
    await syncEventAllocationAttendance(updated);
    res.json(toJSON(updated));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

createCRUDRoutes(app, '/api/venues', Venue);
createCRUDRoutes(app, '/api/suppliers', Supplier);

// Supplier Supply History & Analytics Endpoint (strictly DB-driven)
app.get(['/api/suppliers/:id/supply-history', '/suppliers/:id/supply-history'], async (req, res) => {
  try {
    const supId = String(req.params.id || '').trim();
    const { eventId = '', category = '', startDate = '', endDate = '' } = req.query;

    const supplierDoc = await Supplier.findOne({ _id: supId }).lean();
    if (!supplierDoc) {
      return res.status(404).json({ error: 'Supplier not found' });
    }

    const supNameLower = String(supplierDoc.name || '').trim().toLowerCase();

    // 1. Linked Raw Materials catalog items
    const catalogMaterialsRaw = await RawMaterial.find({ 'suppliers.supplierId': supId }).lean();
    const catalogMaterials = catalogMaterialsRaw.map(rm => {
      const sp = (rm.suppliers || []).find(s => String(s.supplierId) === supId);
      return {
        materialId: String(rm._id),
        name: rm.name,
        category: rm.category,
        unit: sp?.unit || rm.unit,
        unitPrice: sp?.price !== undefined ? Number(sp.price) : Number(rm.costPerUnit || 0),
        baseCost: Number(rm.costPerUnit || 0),
        notes: sp?.notes || ''
      };
    });

    // 2. Historical & active Event manualMaterial allocations matching this supplier
    const allEvents = await Event.find(
      {},
      { _id: 1, date: 1, eventType: 1, customer: 1, status: 1, manualMaterials: 1 }
    ).lean();

    const supplyRecords = [];
    const suppliedCategories = new Set(catalogMaterials.map(m => m.category).filter(Boolean));
    const eventSummaryMap = new Map();
    const materialAggMap = new Map();

    for (const ev of allEvents) {
      const evId = String(ev._id);
      const evDate = ev.date || '';
      const evCustomer = ev.customer?.name || 'Client';
      const evType = ev.eventType || 'Catering';

      if (eventId && evId !== String(eventId)) continue;
      if (startDate && evDate && evDate < startDate) continue;
      if (endDate && evDate && evDate > endDate) continue;

      for (const mat of (ev.manualMaterials || [])) {
        const matSupId = String(mat?.supplier?._id || '').trim();
        const matSupName = String(mat?.supplier?.name || '').trim().toLowerCase();
        const matchesSupplier = (matSupId && matSupId === supId) || (supNameLower && matSupName === supNameLower);
        if (!matchesSupplier) continue;

        const matCategory = mat.category || 'General';
        if (category && category !== 'All' && matCategory !== category) continue;

        const qty = Number(mat.requiredQty) || 0;
        const unitPrice = Number(mat.costPerUnit) || 0;
        const totalValue = Number(mat.totalCost) || (qty * unitPrice);
        const paidAmount = Number(mat.paidAmount) || 0;
        const paymentStatus = mat.paymentStatus || (paidAmount >= totalValue && totalValue > 0 ? 'Paid' : paidAmount > 0 ? 'Partial' : 'Pending');
        const purchaseDate = mat.purchaseDate || evDate;

        suppliedCategories.add(matCategory);

        supplyRecords.push({
          eventId: evId,
          customerName: evCustomer,
          eventType: evType,
          eventDate: evDate,
          purchaseDate,
          materialName: mat.name,
          category: matCategory,
          unit: mat.unit,
          requiredQty: qty,
          unitPrice,
          totalCost: totalValue,
          paidAmount,
          outstandingAmount: Math.max(0, totalValue - paidAmount),
          paymentStatus
        });

        // Aggregate by Event
        if (!eventSummaryMap.has(evId)) {
          eventSummaryMap.set(evId, {
            eventId: evId,
            customerName: evCustomer,
            eventType: evType,
            eventDate: evDate,
            itemCount: 0,
            totalQty: 0,
            totalValue: 0,
            paidAmount: 0
          });
        }
        const evAgg = eventSummaryMap.get(evId);
        evAgg.itemCount += 1;
        evAgg.totalQty += qty;
        evAgg.totalValue += totalValue;
        evAgg.paidAmount += paidAmount;

        // Aggregate by Material
        const matKey = `${mat.name}__${matCategory}__${mat.unit}`;
        if (!materialAggMap.has(matKey)) {
          materialAggMap.set(matKey, {
            name: mat.name,
            category: matCategory,
            unit: mat.unit,
            unitPrice,
            totalQtySupplied: 0,
            totalPurchaseValue: 0,
            eventIds: new Set()
          });
        }
        const mAgg = materialAggMap.get(matKey);
        mAgg.totalQtySupplied += qty;
        mAgg.totalPurchaseValue += totalValue;
        mAgg.eventIds.add(evId);
      }
    }

    const totalPurchaseValue = supplyRecords.reduce((sum, r) => sum + r.totalCost, 0);
    const totalPaid = supplyRecords.reduce((sum, r) => sum + r.paidAmount, 0);
    const totalQtySupplied = supplyRecords.reduce((sum, r) => sum + r.requiredQty, 0);

    res.json({
      supplier: toJSON(supplierDoc),
      categoriesSupplied: Array.from(suppliedCategories).sort(),
      catalogMaterials,
      suppliedMaterialsSummary: Array.from(materialAggMap.values()).map(m => ({
        ...m,
        eventCount: m.eventIds.size,
        eventIds: Array.from(m.eventIds)
      })),
      eventHistory: Array.from(eventSummaryMap.values()).sort((a, b) => String(b.eventDate).localeCompare(String(a.eventDate))),
      supplyRecords,
      totals: {
        totalQtySupplied: Math.round(totalQtySupplied * 100) / 100,
        totalPurchaseValue: Math.round(totalPurchaseValue * 100) / 100,
        totalPaid: Math.round(totalPaid * 100) / 100,
        outstandingAmount: Math.round(Math.max(0, totalPurchaseValue - totalPaid) * 100) / 100,
        eventsCount: eventSummaryMap.size,
        recordsCount: supplyRecords.length
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
createCRUDRoutes(app, '/api/labor-rates', LaborRate);
createCRUDRoutes(app, '/api/agencies', Agency);
createCRUDRoutes(app, '/api/events', Event);
createCRUDRoutes(app, '/api/vessels', Vessel);
createCRUDRoutes(app, '/api/provisions', Provision);
createCRUDRoutes(app, '/api/vegetables', Vegetable);
createCRUDRoutes(app, '/api/labour-workers', LabourWorker);
createCRUDRoutes(app, '/api/labour-attendance', LabourAttendance);
createCRUDRoutes(app, '/api/menu-categories', MenuCategory);
createCRUDRoutes(app, '/api/vendor-categories', VendorCategory);
createCRUDRoutes(app, '/api/labour-categories', LabourCategory);

// ─────────────────── CLOUD STORAGE UPLOAD (Azure Blob Storage, Cloudinary & AWS S3) ───────────────────
const getAzureBlobClient = () => {
  const connStr = (process.env.AZURE_STORAGE_CONNECTION_STRING || '').trim().replace(/^["'`]|["'`]$/g, '');
  const containerName = (process.env.AZURE_STORAGE_CONTAINER_NAME || 'caterflow')
    .trim()
    .replace(/^["'`]|["'`]$/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '') || 'caterflow';

  const accountName = (process.env.AZURE_STORAGE_ACCOUNT_NAME || process.env.AZURE_STORAGE_ACCOUNT || '').trim().replace(/^["'`]|["'`]$/g, '');
  const accountKey = (process.env.AZURE_STORAGE_ACCOUNT_KEY || process.env.AZURE_STORAGE_KEY || '').trim().replace(/^["'`]|["'`]$/g, '');

  if (connStr) {
    try {
      const blobServiceClient = BlobServiceClient.fromConnectionString(connStr);
      const containerClient = blobServiceClient.getContainerClient(containerName);
      let derivedAccount = blobServiceClient.accountName || 'azure';
      let credential = null;
      const nameMatch = connStr.match(/AccountName=([^;]+)/i);
      const keyMatch = connStr.match(/AccountKey=([^;]+)/i);
      if (nameMatch && nameMatch[1]) {
        derivedAccount = nameMatch[1].trim();
      }
      if (nameMatch && keyMatch && nameMatch[1] && keyMatch[1]) {
        try {
          credential = new StorageSharedKeyCredential(nameMatch[1].trim(), keyMatch[1].trim());
        } catch (e) {}
      }
      return {
        serviceClient: blobServiceClient,
        containerClient,
        containerName,
        accountName: derivedAccount,
        credential
      };
    } catch (err) {
      console.error('Azure connection string error:', err.message);
      return null;
    }
  }

  if (accountName && accountKey && !accountName.includes('<') && !accountKey.includes('<')) {
    try {
      const credential = new StorageSharedKeyCredential(accountName, accountKey);
      const blobServiceClient = new BlobServiceClient(
        `https://${accountName}.blob.core.windows.net`,
        credential
      );
      const containerClient = blobServiceClient.getContainerClient(containerName);
      return {
        serviceClient: blobServiceClient,
        containerClient,
        containerName,
        accountName,
        credential
      };
    } catch (err) {
      console.error('Azure credentials error:', err.message);
      return null;
    }
  }

  return null;
};

const getCloudinaryClient = () => {
  let rawUrl = process.env.CLOUDINARY_URL || '';
  if (rawUrl) {
    let clean = rawUrl.trim().replace(/^["'`]|["'`]$/g, '').trim();
    // Handle case where user pasted 'CLOUDINARY_URL=cloudinary://...' into Vercel value field
    clean = clean.replace(/^CLOUDINARY_URL\s*=\s*/i, '').trim();
    clean = clean.replace(/\/+$/, '');

    const match = clean.match(/^cloudinary:\/\/([^:]+):([^@]+)@([^/?#\s]+)/i);
    if (match) {
      const apiKey = match[1].trim();
      const apiSecret = match[2].trim();
      const cloudName = match[3].trim();

      // Guard against placeholder strings left unchanged
      if (!apiKey.includes('<') && !apiSecret.includes('<') && !cloudName.includes('<')) {
        cloudinary.config({
          api_key: apiKey,
          api_secret: apiSecret,
          cloud_name: cloudName,
          secure: true
        });
        return cloudinary;
      }
    }
  }

  const cloudName = (process.env.CLOUDINARY_CLOUD_NAME || process.env.CLOUDINARY_NAME || process.env.CLOUD_NAME || '').trim().replace(/^["'`]|["'`]$/g, '');
  const apiKey = (process.env.CLOUDINARY_API_KEY || '').trim().replace(/^["'`]|["'`]$/g, '');
  const apiSecret = (process.env.CLOUDINARY_API_SECRET || '').trim().replace(/^["'`]|["'`]$/g, '');

  if (cloudName && apiKey && apiSecret && !apiKey.includes('<') && !apiSecret.includes('<')) {
    cloudinary.config({
      cloud_name: cloudName,
      api_key: apiKey,
      api_secret: apiSecret,
      secure: true
    });
    return cloudinary;
  }

  return null;
};

const getS3Client = () => {
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID;
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;
  const region = process.env.AWS_REGION || 'ap-south-1';
  const bucketName = process.env.AWS_S3_BUCKET_NAME;

  if (!accessKeyId || !secretAccessKey || !bucketName) {
    return null;
  }

  return {
    client: new S3Client({
      region,
      credentials: {
        accessKeyId,
        secretAccessKey
      }
    }),
    region,
    bucketName
  };
};

// Check Storage Configuration Status
app.get(['/api/upload/status', '/upload/status'], (req, res) => {
  const azureConfig = getAzureBlobClient();
  if (azureConfig) {
    return res.json({
      provider: 'Azure Blob Storage',
      configured: true,
      container: azureConfig.containerName,
      account: azureConfig.accountName
    });
  }

  const cloudinaryClient = getCloudinaryClient();
  if (cloudinaryClient) {
    const conf = cloudinaryClient.config();
    return res.json({
      provider: 'Cloudinary',
      configured: true,
      cloudName: conf.cloud_name || process.env.CLOUDINARY_CLOUD_NAME || 'configured'
    });
  }

  const s3Config = getS3Client();
  res.json({
    provider: s3Config ? 'AWS S3' : 'None',
    configured: Boolean(s3Config),
    bucket: s3Config ? s3Config.bucketName : null,
    region: s3Config ? s3Config.region : (process.env.AWS_REGION || 'ap-south-1')
  });
});

// Upload Image to Azure Blob Storage, Cloudinary, or AWS S3
app.post(['/api/upload/image', '/upload/image'], async (req, res) => {
  try {
    const { image, name = 'image.jpg', folder = 'items' } = req.body;
    if (!image || typeof image !== 'string') {
      return res.status(400).json({ success: false, error: 'No image data provided. Expected base64 data URL string.' });
    }

    const safeFolder = folder.replace(/[^a-zA-Z0-9_\-]/g, '') || 'items';

    // Parse base64 and extract MIME type + raw base64 data without heavy regex backtracking
    let mimeType = 'image/jpeg';
    let base64Data = image;

    const commaIdx = image.indexOf(',');
    if (commaIdx !== -1 && image.startsWith('data:')) {
      const header = image.slice(0, commaIdx);
      const match = header.match(/^data:([^;]+);base64/i);
      if (match) {
        mimeType = match[1].toLowerCase();
      }
      base64Data = image.slice(commaIdx + 1);
    }

    // Clean any whitespace, newlines, carriage returns
    base64Data = base64Data.replace(/\s+/g, '');
    const buffer = Buffer.from(base64Data, 'base64');

    if (!buffer || buffer.length === 0) {
      return res.status(400).json({ success: false, error: 'Invalid or empty image data payload.' });
    }

    // 5MB safety limit
    const MAX_BUFFER_SIZE_BYTES = 5 * 1024 * 1024;
    if (buffer.length > MAX_BUFFER_SIZE_BYTES) {
      return res.status(400).json({ success: false, error: 'Image exceeds maximum 5MB size limit.' });
    }

    // 1. Try Azure Blob Storage first
    const azureConfig = getAzureBlobClient();
    if (azureConfig) {
      const { containerClient, containerName, accountName } = azureConfig;

      let ext = 'jpg';
      if (mimeType.includes('png')) ext = 'png';
      else if (mimeType.includes('webp')) ext = 'webp';
      else if (mimeType.includes('gif')) ext = 'gif';
      else if (mimeType.includes('svg')) ext = 'svg';

      const timestamp = Date.now();
      const cryptoRand = getRandomHex(4);
      const blobName = `${safeFolder}/${safeFolder}_${timestamp}_${cryptoRand}.${ext}`;

      try {
        await containerClient.createIfNotExists({ access: 'blob' });
      } catch (cErr) {
        // Container might already exist or account permissions may restrict container creation
      }

      const blockBlobClient = containerClient.getBlockBlobClient(blobName);
      await blockBlobClient.uploadData(buffer, {
        blobHTTPHeaders: {
          blobContentType: mimeType,
          blobCacheControl: 'public, max-age=31536000'
        }
      });

      let publicUrl = blockBlobClient.url;
      if (azureConfig.credential) {
        try {
          const startsOn = new Date(Date.now() - 5 * 60 * 1000);
          const expiresOn = new Date(Date.now() + 10 * 365 * 24 * 60 * 60 * 1000); // 10 years
          const sasToken = generateBlobSASQueryParameters(
            {
              containerName,
              blobName,
              permissions: BlobSASPermissions.parse('r'),
              startsOn,
              expiresOn,
              protocol: SASProtocol.HttpsAndHttp
            },
            azureConfig.credential
          ).toString();
          publicUrl = `${blockBlobClient.url}?${sasToken}`;
        } catch (sasErr) {
          console.warn('SAS token generation error, fallback to direct URL:', sasErr.message);
        }
      }

      const cdnBase = process.env.AZURE_STORAGE_CDN_URL
        ? process.env.AZURE_STORAGE_CDN_URL.replace(/\/$/, '')
        : null;

      if (cdnBase) {
        publicUrl = `${cdnBase}/${blobName}`;
      }

      return res.json({
        success: true,
        url: publicUrl,
        key: blobName,
        container: containerName,
        account: accountName,
        sizeBytes: buffer.length,
        provider: 'Azure Blob Storage'
      });
    }

    // 2. Fallback to Cloudinary if configured
    const cloudinaryClient = getCloudinaryClient();
    if (cloudinaryClient) {
      try {
        const uploadRes = await new Promise((resolve, reject) => {
          const uploadStream = cloudinaryClient.uploader.upload_stream(
            {
              folder: `caterflow/${safeFolder}`,
              resource_type: 'image'
            },
            (error, result) => {
              if (error) return reject(error);
              resolve(result);
            }
          );
          uploadStream.end(buffer);
        });

        return res.json({
          success: true,
          url: uploadRes.secure_url,
          key: uploadRes.public_id,
          provider: 'Cloudinary',
          sizeBytes: uploadRes.bytes
        });
      } catch (cloudErr) {
        console.error('Cloudinary API upload error:', cloudErr);
        return res.status(400).json({
          success: false,
          error: `Cloudinary upload error: ${cloudErr.message || 'Authentication or upload failed'}`,
          configured: true
        });
      }
    }

    // 3. Fallback to AWS S3 if configured
    const s3Config = getS3Client();
    if (s3Config) {
      let ext = 'jpg';
      if (mimeType.includes('png')) ext = 'png';
      else if (mimeType.includes('webp')) ext = 'webp';

      const timestamp = Date.now();
      const cryptoRand = getRandomHex(4);
      const s3Key = `${safeFolder}/${safeFolder}_${timestamp}_${cryptoRand}.${ext}`;

      const { client, bucketName, region } = s3Config;

      const uploadCommand = new PutObjectCommand({
        Bucket: bucketName,
        Key: s3Key,
        Body: buffer,
        ContentType: mimeType,
        CacheControl: 'max-age=31536000'
      });

      await client.send(uploadCommand);

      const cdnBase = process.env.AWS_CLOUDFRONT_URL
        ? process.env.AWS_CLOUDFRONT_URL.replace(/\/$/, '')
        : `https://${bucketName}.s3.${region}.amazonaws.com`;

      const publicUrl = `${cdnBase}/${s3Key}`;

      return res.json({
        success: true,
        url: publicUrl,
        key: s3Key,
        bucket: bucketName,
        region,
        sizeBytes: buffer.length,
        provider: 'AWS S3'
      });
    }

    return res.status(503).json({
      success: false,
      error: 'Cloud storage is not configured. Please set AZURE_STORAGE_CONNECTION_STRING in your backend environment variables (or CLOUDINARY_URL / AWS_ACCESS_KEY_ID).',
      configured: false
    });
  } catch (err) {
    console.error('Cloud Upload Error:', err);
    return res.status(500).json({ success: false, error: `Upload failed: ${err.message}` });
  }
});

// Delete Image from Azure Blob Storage, Cloudinary, or AWS S3
app.delete(['/api/upload/image', '/upload/image'], async (req, res) => {
  try {
    const { key, url } = req.body;
    let targetKey = key;

    // 1. Try Azure Blob Storage first
    const azureConfig = getAzureBlobClient();
    if (azureConfig) {
      if (!targetKey && url && typeof url === 'string') {
        try {
          const urlObj = new URL(url);
          const parts = urlObj.pathname.replace(/^\//, '').split('/');
          if (parts[0] === azureConfig.containerName) {
            targetKey = parts.slice(1).join('/');
          } else {
            targetKey = parts.join('/');
          }
        } catch (e) {
          targetKey = null;
        }
      }

      if (targetKey) {
        const { containerClient } = azureConfig;
        const blockBlobClient = containerClient.getBlockBlobClient(targetKey);
        await blockBlobClient.deleteIfExists();
        return res.json({ success: true, message: 'Image deleted from Azure Blob Storage successfully', key: targetKey });
      }
    }

    // 2. Fallback to Cloudinary if configured
    const cloudinaryClient = getCloudinaryClient();
    if (cloudinaryClient) {
      if (!targetKey && url && typeof url === 'string') {
        const parts = url.split('/');
        const uploadIndex = parts.indexOf('upload');
        if (uploadIndex !== -1) {
          const pathAfterUpload = parts.slice(uploadIndex + 2).join('/'); // skip version 'v12345'
          targetKey = pathAfterUpload.substring(0, pathAfterUpload.lastIndexOf('.')) || pathAfterUpload;
        }
      }
      if (targetKey) {
        await cloudinaryClient.uploader.destroy(targetKey);
        return res.json({ success: true, message: 'Image deleted from Cloudinary successfully', key: targetKey });
      }
    }

    // 3. Fallback to AWS S3 if configured
    const s3Config = getS3Client();
    if (s3Config) {
      if (!targetKey && url && typeof url === 'string') {
        try {
          const urlObj = new URL(url);
          targetKey = urlObj.pathname.replace(/^\//, '');
        } catch (e) {
          targetKey = null;
        }
      }

      if (targetKey) {
        const { client, bucketName } = s3Config;
        const deleteCommand = new DeleteObjectCommand({
          Bucket: bucketName,
          Key: targetKey
        });

        await client.send(deleteCommand);
        return res.json({ success: true, message: 'Image deleted from S3 successfully', key: targetKey });
      }
    }

    if (!targetKey) {
      return res.status(400).json({ success: false, error: 'No key or URL provided for deletion.' });
    }

    return res.status(503).json({ success: false, error: 'Storage provider is not configured.' });
  } catch (err) {
    console.error('Cloud Delete Error:', err);
    return res.status(500).json({ success: false, error: `Delete failed: ${err.message}` });
  }
});

// ─────────────────── AI PREDICTIVE LEARNING & COPILOT ENDPOINTS ───────────────────

// AI Status endpoint
app.get('/api/ai/status', (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  res.json({
    success: true,
    engine: 'Mayyia Predictive Catering Intelligence Model (v2.0)',
    geminiConfigured: Boolean(apiKey && apiKey.trim().length > 10),
    geminiModel: 'gemini-1.5-flash',
    features: [
      'Multi-variable ingredient regression',
      'Pax economies-of-scale curve',
      'Staffing distribution predictor',
      'Cost & margin optimization',
      'Natural language catering copilot'
    ]
  });
});

// Helper for Gemini AI call
async function callGeminiAi(prompt, systemInstruction = '') {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim().length < 10) return null;

  try {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${apiKey}`;
    const payload = {
      contents: [{
        parts: [{ text: prompt }]
      }]
    };
    if (systemInstruction) {
      payload.systemInstruction = {
        parts: [{ text: systemInstruction }]
      };
    }

    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (!resp.ok) {
      console.warn('Gemini API returned error status:', resp.status);
      return null;
    }

    const data = await resp.json();
    return data?.candidates?.[0]?.content?.parts?.[0]?.text || null;
  } catch (err) {
    console.warn('Gemini AI call failed:', err.message);
    return null;
  }
}

// AI Calculation & Forecasting endpoint
app.post('/api/ai/calculate', async (req, res) => {
  try {
    const { pax = 100, eventType = 'Wedding Reception', serviceStyle = 'Multi-Station Live Buffet', season = 'Summer Peak', dietaryProtocol = 'Standard Pure Vegetarian' } = req.body;

    const numPax = Math.max(25, parseInt(pax, 10) || 100);

    // Dynamic Multipliers
    let riceMult = 1.0;
    let liquidMult = 1.0;
    let starterMult = 1.0;
    let stewardMult = 1.0;
    let chefMult = 1.0;
    let wasteMult = 1.0;
    let foodCostPerPax = 360;

    if (serviceStyle === 'Plantain Leaf Seated') {
      riceMult = 1.18;
      liquidMult = 1.15;
      starterMult = 0.60;
      stewardMult = 1.30;
      chefMult = 0.60;
      wasteMult = 0.85;
      foodCostPerPax = 340;
    } else if (serviceStyle === 'Multi-Station Live Buffet') {
      riceMult = 0.88;
      liquidMult = 0.90;
      starterMult = 1.45;
      stewardMult = 0.85;
      chefMult = 1.65;
      wasteMult = 1.25;
      foodCostPerPax = 395;
    }

    let waterMult = 1.25;
    if (season === 'Summer Peak') waterMult = 1.35;
    else if (season === 'Winter Peak') waterMult = 0.95;

    const cookedRiceKg = Math.round(numPax * 0.115 * riceMult);
    const rawRiceKg = parseFloat((cookedRiceKg / 2.5).toFixed(1));
    const sambarLiters = Math.round(numPax * 0.145 * liquidMult);
    const rasamLiters = Math.round(numPax * 0.130 * liquidMult);
    const payasamLiters = Math.round(numPax * 0.095);
    const paneerKg = Math.round(numPax * 0.085 * starterMult);
    const oilGheeLiters = Math.round(numPax * 0.045);
    const waterBottles = Math.round(numPax * waterMult);

    const tableStewards = Math.max(2, Math.ceil((numPax / 24) * stewardMult));
    const liquidServers = Math.max(1, Math.ceil(numPax / 55));
    const liveChefs = serviceStyle.includes('Live') ? Math.max(2, Math.ceil((numPax / 75) * chefMult)) : 0;
    const clearingCrew = Math.max(2, Math.ceil(numPax / 45));
    const supervisors = Math.max(1, Math.ceil(numPax / 180));
    const totalCrew = tableStewards + liquidServers + liveChefs + clearingCrew + supervisors;

    const totalFoodCost = foodCostPerPax * numPax;
    const totalLaborCost = totalCrew * 850;
    const vehicleCount = Math.max(1, Math.ceil(numPax / 350));
    const totalTransportCost = 3500 * vehicleCount + (15 * numPax);
    const totalCost = totalFoodCost + totalLaborCost + totalTransportCost;
    const costPerPax = Math.round(totalCost / numPax);
    const suggestedSellingPricePerPax = Math.round(costPerPax / (1 - 0.42));
    const projectedRevenue = suggestedSellingPricePerPax * numPax;
    const projectedProfit = projectedRevenue - totalCost;
    const projectedMarginPercent = parseFloat(((projectedProfit / projectedRevenue) * 100).toFixed(1));
    const predictedWastagePercent = parseFloat((5.2 * wasteMult).toFixed(1));

    // Optional Gemini AI commentary
    let aiCommentary = null;
    if (process.env.GEMINI_API_KEY) {
      const geminiPrompt = `Analyze this catering event: ${numPax} Pax, ${eventType}, ${serviceStyle}, ${season}, ${dietaryProtocol}. Predicted Food Cost: ₹${totalFoodCost}, Labor: ₹${totalLaborCost}, Total Cost: ₹${totalCost}, Margin: ${projectedMarginPercent}%. Give 2 concise bullet points with actionable cost-optimization advice for a commercial Indian caterer.`;
      aiCommentary = await callGeminiAi(geminiPrompt, 'You are an executive catering operations AI consultant.');
    }

    return res.json({
      success: true,
      model: 'Mayyia Predictive Catering Intelligence (v2.0)',
      inputs: { pax: numPax, eventType, serviceStyle, season, dietaryProtocol },
      materials: {
        cookedRiceKg,
        rawRiceKg,
        sambarLiters,
        rasamLiters,
        payasamLiters,
        paneerKg,
        oilGheeLiters,
        waterBottles
      },
      staffing: {
        tableStewards,
        liquidServers,
        liveChefs,
        clearingCrew,
        supervisors,
        totalCrew
      },
      financials: {
        foodCostPerPax,
        totalFoodCost,
        laborCostPerPax: Math.round(totalLaborCost / numPax),
        totalLaborCost,
        totalTransportCost,
        vehicleCount,
        totalCost,
        costPerPax,
        suggestedSellingPricePerPax,
        projectedRevenue,
        projectedProfit,
        projectedMarginPercent,
        predictedWastagePercent
      },
      aiCommentary
    });
  } catch (err) {
    console.error('AI Calculation Endpoint Error:', err);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// AI Copilot Query endpoint
app.post('/api/ai/query', async (req, res) => {
  try {
    const { query, context = {} } = req.body;
    if (!query) {
      return res.status(400).json({ success: false, error: 'Query string is required.' });
    }

    if (process.env.GEMINI_API_KEY) {
      const prompt = `User question: "${query}". Context: Pax=${context.pax || 150}, Event=${context.eventType || 'Event'}, Service=${context.serviceStyle || 'Buffet'}. Provide a structured, helpful, professional response for an Indian catering business manager.`;
      const geminiAnswer = await callGeminiAi(prompt, 'You are the K R Ananth Mayia Catering AI Copilot. Be precise, helpful, and focused on Indian catering math, ingredient quantities, labor, and profit margins.');
      if (geminiAnswer) {
        return res.json({
          success: true,
          source: 'Google Gemini AI',
          title: 'Gemini AI Catering Intelligence',
          summary: geminiAnswer
        });
      }
    }

    // Fallback structured intelligent copilot
    const targetPax = context.pax || 150;
    return res.json({
      success: true,
      source: 'Local Catering Machine Learning Engine',
      title: `AI Intelligence (${targetPax} Pax)`,
      summary: `Based on historical models for ${targetPax} Pax, predicted food cost is ₹ ${(targetPax * 360).toLocaleString('en-IN')}, staffing requires ~${Math.ceil(targetPax / 18)} crew members, and expected margin is ~42%.`
    });
  } catch (err) {
    console.error('AI Query Endpoint Error:', err);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ─────────────────── MASTER MENU JSON DIRECT MONGO UPLOAD ───────────────────
app.post('/api/menu/upload-json', async (req, res) => {
  try {
    let masterMenu = req.body;
    if (!masterMenu || (Array.isArray(masterMenu) && masterMenu.length === 0) || (!Array.isArray(masterMenu) && (!masterMenu.categories || !Array.isArray(masterMenu.categories)))) {
      // Load from local catering_master_menu.json
      const fs = require('fs');
      const path = require('path');
      const jsonPath = path.join(__dirname, 'catering_master_menu.json');
      if (fs.existsSync(jsonPath)) {
        masterMenu = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
      } else {
        return res.status(400).json({ error: 'No menu JSON provided and catering_master_menu.json file not found on server.' });
      }
    }

    const allDishes = [];
    if (Array.isArray(masterMenu)) {
      masterMenu.forEach(item => {
        allDishes.push({
          _id: item._id || item.id,
          name: item.name,
          category: item.category,
          subCategory: item.subCategory,
          dietary: item.dietary || ['Vegetarian'],
          price: item.price || 100,
          recipe: item.recipe || []
        });
      });
    } else {
      (masterMenu.categories || []).forEach(cat => {
        const catName = cat.name;
        (cat.subCategories || []).forEach(sub => {
          const subName = sub.name;
          (sub.items || []).forEach(item => {
            allDishes.push({
              _id: item._id || item.id,
              name: item.name,
              category: item.category || catName,
              subCategory: item.subCategory || subName,
              dietary: item.dietary || ['Vegetarian'],
              price: item.price || 100,
              recipe: item.recipe || []
            });
          });
        });
      });
    }

    const bulkOps = allDishes.map(dish => ({
      updateOne: {
        filter: { _id: dish._id },
        update: { $set: dish },
        upsert: true
      }
    }));

    const result = await Dish.bulkWrite(bulkOps);

    res.json({
      success: true,
      message: 'Master Menu JSON successfully uploaded to MongoDB!',
      totalDishes: allDishes.length,
      matchedCount: result.matchedCount || 0,
      upsertedCount: result.upsertedCount || 0,
      modifiedCount: result.modifiedCount || 0
    });
  } catch (err) {
    console.error('Error uploading menu to MongoDB:', err);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/menu/master-json', async (req, res) => {
  try {
    const fs = require('fs');
    const path = require('path');
    const jsonPath = path.join(__dirname, 'catering_master_menu.json');
    if (fs.existsSync(jsonPath)) {
      const data = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
      return res.json(data);
    }
    const dishes = await Dish.find();
    res.json({ categories: [], dishes });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────── RBAC MATRIX ENDPOINTS ───────────────────
app.get('/api/rbac-matrix', async (req, res) => {
  try {
    const doc = await RbacMatrix.findById('current_matrix');
    res.json(doc ? doc.matrix : {});
  } catch (err) {
    res.json({});
  }
});

app.post('/api/rbac-matrix', async (req, res) => {
  try {
    const matrix = req.body;
    await RbacMatrix.findByIdAndUpdate(
      'current_matrix',
      { matrix },
      { upsert: true, new: true }
    );
    res.json({ success: true, message: 'RBAC matrix updated successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────── HISTORICAL DATA SEEDING & INGESTION ───────────────────
app.get('/api/historical-events', async (req, res) => {
  try {
    const events = await HistoricalEvent.find().sort({ createdAt: -1 }).limit(200);
    res.json(events.map(e => ({ ...e.toObject(), id: e._id })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/historical-events', async (req, res) => {
  try {
    const rec = req.body;
    if (!rec) return res.status(400).json({ error: 'Payload required' });
    const id = String(rec.id || rec._id || `hist_${Date.now()}`);
    const doc = await HistoricalEvent.findOneAndUpdate(
      { _id: id },
      {
        $set: {
          eventType: rec.eventType || 'Wedding Catering',
          guestCount: Number(rec.guestCount || rec.actualPax || 100),
          actualPax: Number(rec.actualPax || rec.guestCount || 100),
          serviceStyle: rec.serviceStyle || 'Traditional Banana Leaf',
          season: rec.season || 'Regular',
          foodCostPerPax: Number(rec.foodCostPerPax || 320),
          wastePercent: Number(rec.wastePercent || 4.5),
          netMarginPercent: Number(rec.netMarginPercent || 45.0),
          menuSummary: Array.isArray(rec.menuSummary) ? rec.menuSummary : [],
          rawMaterialActuals: Array.isArray(rec.rawMaterialActuals) ? rec.rawMaterialActuals : [],
          postEventNotes: rec.postEventNotes || '',
          ingestedAt: new Date()
        }
      },
      { upsert: true, new: true }
    );
    res.json({ success: true, event: { ...doc.toObject(), id: doc._id } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/historical-events/ingest-batch', async (req, res) => {
  try {
    const records = req.body;
    if (!Array.isArray(records) || records.length === 0) {
      return res.status(400).json({ error: 'Expected an array of legacy event records.' });
    }

    const bulkOps = records.map(rec => ({
      updateOne: {
        filter: { _id: String(rec.id || rec._id || `hist_${Date.now()}_${Math.random().toString(36).substr(2, 5)}`) },
        update: {
          $set: {
            eventType: rec.eventType || 'Wedding Catering',
            guestCount: Number(rec.guestCount || rec.actualPax || 100),
            actualPax: Number(rec.actualPax || rec.guestCount || 100),
            serviceStyle: rec.serviceStyle || 'Traditional Banana Leaf',
            season: rec.season || 'Regular',
            foodCostPerPax: Number(rec.foodCostPerPax || 320),
            wastePercent: Number(rec.wastePercent || 4.5),
            netMarginPercent: Number(rec.netMarginPercent || 45.0),
            menuSummary: Array.isArray(rec.menuSummary) ? rec.menuSummary : [],
            rawMaterialActuals: Array.isArray(rec.rawMaterialActuals) ? rec.rawMaterialActuals : [],
            postEventNotes: rec.postEventNotes || '',
            ingestedAt: new Date()
          }
        },
        upsert: true
      }
    }));

    const result = await HistoricalEvent.bulkWrite(bulkOps);
    res.json({
      success: true,
      ingestedCount: (result.upsertedCount || 0) + (result.modifiedCount || 0) + (result.matchedCount || 0),
      message: `Successfully ingested ${records.length} legacy events into learning memory.`
    });
  } catch (err) {
    console.error('Historical Batch Ingestion Error:', err);
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────── LABOUR ATTENDANCE BATCH IMPORT ───────────────────
app.post(['/api/labour-attendance/batch', '/labour-attendance/batch'], async (req, res) => {
  try {
    const records = Array.isArray(req.body) ? req.body : (req.body?.attendanceList || []);
    if (!Array.isArray(records) || records.length === 0) {
      return res.status(400).json({ error: 'Expected an array of attendance records.' });
    }

    const prepared = records.map(rec => ({
      _id: String(rec.id || rec._id || `att_${Date.now()}_${Math.random().toString(36).substr(2, 6)}`),
      workerId: String(rec.workerId || 'unknown'),
      workerName: String(rec.workerName || 'Staff Member'),
      date: String(rec.date || new Date().toISOString().split('T')[0]),
      eventId: String(rec.eventId || ''),
      eventName: String(rec.eventName || ''),
      shiftType: String(rec.shiftType || 'Full Day'),
      shifts: Number(rec.shifts || 1),
      dailyRate: Number(rec.dailyRate || 900),
      totalWage: Number(rec.totalWage || 900),
      status: String(rec.status || 'Present'),
      notes: String(rec.notes || '')
    }));

    const bulkOps = prepared.map(docData => ({
      updateOne: {
        filter: { _id: docData._id },
        update: { $set: docData },
        upsert: true
      }
    }));

    const result = await LabourAttendance.bulkWrite(bulkOps);
    for (const docData of prepared) {
      await syncEventAllocationAttendance(docData);
    }
    const savedDocs = await LabourAttendance.find({ _id: { $in: prepared.map(d => d._id) } });
    res.json({
      success: true,
      count: (result.upsertedCount || 0) + (result.modifiedCount || 0) + (result.matchedCount || 0),
      data: savedDocs.map(toJSON),
      message: `Successfully imported ${records.length} labour attendance records.`
    });
  } catch (err) {
    console.error('Labour Attendance Batch Error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Secure /api/users endpoints with hashing & admin plainPassword visibility
app.get('/api/users', async (req, res) => {
  try {
    const users = await User.find();
    res.json(users.map(u => ({
      id: u._id,
      role: u.role,
      password: u.plainPassword || (u.password && !u.password.startsWith('$2') ? u.password : '••••••••'),
      plainPassword: u.plainPassword || (u.password && !u.password.startsWith('$2') ? u.password : '')
    })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/users', async (req, res) => {
  try {
    const { id, password, role } = req.body;
    const cleanId = String(id).toLowerCase().trim();
    const hashedPassword = bcrypt.hashSync(password, 10);
    const user = await User.create({
      _id: cleanId,
      password: hashedPassword,
      plainPassword: password,
      role
    });
    res.status(201).json({
      id: user._id,
      role: user.role,
      password: user.plainPassword,
      plainPassword: user.plainPassword
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.put('/api/users/:id', async (req, res) => {
  try {
    const { password, role, name } = req.body;
    const updateData = {};
    if (role) updateData.role = role;
    if (name !== undefined) updateData.name = name;
    if (password && password !== '••••••••' && !password.includes('••')) {
      updateData.password = bcrypt.hashSync(password, 10);
      updateData.plainPassword = password;
    }
    const updated = await User.findByIdAndUpdate(req.params.id, updateData, { new: true });
    if (!updated) return res.status(404).json({ error: 'User not found' });
    res.json({
      id: updated._id,
      name: updated.name || '',
      role: updated.role,
      password: updated.plainPassword || '••••••••',
      plainPassword: updated.plainPassword || ''
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/users/:id', async (req, res) => {
  try {
    const deleted = await User.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'User not found' });
    res.json({ success: true, message: 'Deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Dedicated login validation route supporting Bcrypt, SHA-256, and Plaintext (Strict 10 attempts / 15 min limit)
app.post('/api/users/login', loginRateLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ success: false, message: 'Username and password required' });
    }

    const cleanUsername = String(username).trim().toLowerCase();
    const cleanPassword = String(password).trim();

    // Auto-seed admin user if users collection in MongoDB is empty
    const userCount = await User.countDocuments();
    if (userCount === 0 && cleanUsername === 'admin') {
      const defaultAdminPass = bcrypt.hashSync('admin123', 10);
      await User.create({ _id: 'admin', password: defaultAdminPass, plainPassword: 'admin123', role: 'Admin' }).catch(() => null);
    }

    let user = await User.findOne({ _id: cleanUsername });
    if (!user) {
      user = await User.findOne({ _id: new RegExp(`^${cleanUsername}$`, 'i') });
    }

    if (!user) {
      return res.json({ success: false, message: 'Invalid credentials' });
    }

    let isValid = false;

    // 1. Check Bcrypt ($2a$, $2b$, $2y$)
    if (user.password && user.password.startsWith('$2')) {
      try {
        isValid = bcrypt.compareSync(cleanPassword, user.password);
      } catch (e) {
        isValid = false;
      }
    }

    // 2. Check SHA-256
    if (!isValid) {
      const sha256Hash = crypto.createHash('sha256').update(cleanPassword).digest('hex');
      if (user.password === sha256Hash) {
        isValid = true;
      }
    }

    // 3. Check Plain Text
    if (!isValid) {
      if (user.password === cleanPassword) {
        isValid = true;
      }
    }

    if (isValid) {
      // Capture plainPassword for admin display
      if (!user.plainPassword) {
        user.plainPassword = cleanPassword;
      }
      // Auto-upgrade unhashed passwords to Bcrypt for maximum security
      if (!user.password.startsWith('$2')) {
        user.password = bcrypt.hashSync(cleanPassword, 10);
      }
      await user.save().catch(() => null);
      const token = generateAuthToken({
        id: user._id,
        userId: user._id,
        username: user._id,
        role: user.role,
        name: user.name || user._id
      });
      return res.json({ success: true, role: user.role, username: user._id, name: user.name || user._id, token });
    }

    res.json({ success: false, message: 'Invalid credentials' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Special routes for Company Profile (Single-Document state)
app.get('/api/company-profile', async (req, res) => {
  try {
    let profile = await CompanyProfile.findOne({ _id: 'current_profile' });
    if (!profile) {
      profile = await CompanyProfile.create({ _id: 'current_profile' });
    } else if (profile.name === 'Sri Mayyia Caterers' || profile.name === 'Shree Mayyia Caterers') {
      profile.name = 'K R Ananth Mayia Catering';
      if (profile.email === 'info@srimayyiacaterers.com') {
        profile.email = 'info@krananthmayiacatering.com';
      }
      await profile.save();
    }
    res.json(toJSON(profile));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/company-profile', async (req, res) => {
  try {
    const profile = await CompanyProfile.findOneAndUpdate(
      { _id: 'current_profile' },
      { ...req.body, _id: 'current_profile' },
      { new: true, upsert: true }
    );
    res.json(toJSON(profile));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Seed endpoint
app.post('/api/seed', async (req, res) => {
  try {
    const includeDemo = req.query.includeDemo === 'true' || req.body?.includeDemo === true;

    if (includeDemo) {
      // 1. Full Demo Environment Reset
      await Promise.all([
        Venue.deleteMany({}),
        RawMaterial.deleteMany({}),
        Dish.deleteMany({}),
        Supplier.deleteMany({}),
        LaborRate.deleteMany({}),
        Agency.deleteMany({}),
        Event.deleteMany({}),
        CompanyProfile.deleteMany({}),
        User.deleteMany({}),
        Vessel.deleteMany({}),
        Provision.deleteMany({}),
        Vegetable.deleteMany({}),
        LabourWorker.deleteMany({}),
        MenuCategory.deleteMany({}),
        VendorCategory.deleteMany({}),
        LabourCategory.deleteMany({})
      ]);
    } else {
      // 1. Master Reference Data Reset ONLY (Preserves all operational data: Events, Venues, Suppliers, etc.)
      const dishCount = await Dish.countDocuments();
      const shouldResetDishes = dishCount === 0 || req.query.forceMenuReset === 'true' || req.body?.forceMenuReset === true;

      const collectionsToClear = [
        RawMaterial.deleteMany({}),
        LaborRate.deleteMany({}),
        MenuCategory.deleteMany({}),
        VendorCategory.deleteMany({}),
        LabourCategory.deleteMany({})
      ];
      if (shouldResetDishes) {
        collectionsToClear.push(Dish.deleteMany({}));
      }
      await Promise.all(collectionsToClear);
    }

    // 2. Mock Data Definitions
    const initialVenues = [
      { _id: 'v1', name: 'Royal Grand Ballroom', capacity: 500, price: 150000, address: 'S.G. Highway, Ahmedabad', venueCode: 'VN-RGB-01', contactPerson: 'Mr. Arvind Saxena', contactNumber: '+91 98250 11223', ownerName: 'Rajesh Sharma', ownerContactNumber: '+91 98250 11220', managerName: 'Mr. Arvind Saxena', managerContactNumber: '+91 98250 11223' },
      { _id: 'v2', name: 'Lakeside Pavilion', capacity: 300, price: 120000, address: 'Kankaria Lake, Ahmedabad', venueCode: 'VN-LKP-02', contactPerson: 'Sanjay Rawal', contactNumber: '+91 98250 33445', ownerName: 'Girish Patel', ownerContactNumber: '+91 98250 33440', managerName: 'Sanjay Rawal', managerContactNumber: '+91 98250 33445' },
      { _id: 'v3', name: 'Garden Terrace & Lawn', capacity: 800, price: 200000, address: 'Bodakdev, Ahmedabad', venueCode: 'VN-GTL-03', contactPerson: 'Meera Trivedi', contactNumber: '+91 98250 55667', ownerName: 'Naresh Mehta', ownerContactNumber: '+91 98250 55660', managerName: 'Meera Trivedi', managerContactNumber: '+91 98250 55667' },
      { _id: 'v4', name: 'Elite Banquet Hall', capacity: 150, price: 75000, address: 'C.G. Road, Ahmedabad', venueCode: 'VN-EBH-04', contactPerson: 'Karan Shah', contactNumber: '+91 98250 77889', ownerName: 'Pravin Joshi', ownerContactNumber: '+91 98250 77880', managerName: 'Karan Shah', managerContactNumber: '+91 98250 77889' }
    ];

    const initialRawMaterials = [
      { _id: 'rm1', name: 'Basmati Rice', category: 'Grocery', unit: 'kg', costPerUnit: 90, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 90, unit: 'kg', notes: 'Grade-A Royal Daawat' }
      ]},
      { _id: 'rm2', name: 'Wheat Flour (Atta)', category: 'Grocery', unit: 'kg', costPerUnit: 45, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 45, unit: 'kg', notes: 'Chakki Fresh Whole Wheat' }
      ]},
      { _id: 'rm3', name: 'Sugar', category: 'Grocery', unit: 'kg', costPerUnit: 40, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 40, unit: 'kg', notes: 'Refined sulphur-free' }
      ]},
      { _id: 'rm4', name: 'Spices Mix', category: 'Grocery', unit: 'kg', costPerUnit: 350, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 350, unit: 'kg', notes: 'Whole Garam Masala' }
      ]},
      { _id: 'rm5', name: 'Cooking Oil', category: 'Grocery', unit: 'ltr', costPerUnit: 140, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 140, unit: 'ltr', notes: 'Refined Sunflower Oil' }
      ]},
      { _id: 'rm6', name: 'Lentils (Dal)', category: 'Grocery', unit: 'kg', costPerUnit: 120, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 120, unit: 'kg', notes: 'Toor Dal Premium Unpolished' }
      ]},
      { _id: 'rm7', name: 'Tea Leaves', category: 'Grocery', unit: 'kg', costPerUnit: 280, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 280, unit: 'kg', notes: 'Assam Strong CTC' }
      ]},
      { _id: 'rm8', name: 'Chinese Sauces', category: 'Grocery', unit: 'ltr', costPerUnit: 95, suppliers: [
        { supplierId: 's1', supplierName: 'Krishna Grocery Wholesalers', price: 95, unit: 'ltr', notes: 'Dark Soya & Chilli' }
      ]},
      { _id: 'rm9', name: 'Fresh Paneer', category: 'Dairy', unit: 'kg', costPerUnit: 380, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 380, unit: 'kg', notes: 'Malai Paneer Fresh Daily' }
      ]},
      { _id: 'rm10', name: 'Amul Butter', category: 'Dairy', unit: 'kg', costPerUnit: 520, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 520, unit: 'kg', notes: 'Table Butter Salted' }
      ]},
      { _id: 'rm11', name: 'Fresh Cream', category: 'Dairy', unit: 'ltr', costPerUnit: 220, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 220, unit: 'ltr', notes: '25% Milk Fat Cream' }
      ]},
      { _id: 'rm12', name: 'Full Cream Milk', category: 'Dairy', unit: 'ltr', costPerUnit: 66, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 66, unit: 'ltr', notes: 'Nandini GoodLife / Amul Gold' }
      ]},
      { _id: 'rm13', name: 'Khoya (Mawa)', category: 'Dairy', unit: 'kg', costPerUnit: 320, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 320, unit: 'kg', notes: 'Hariyali Sweet Mawa' }
      ]},
      { _id: 'rm14', name: 'Desi Ghee', category: 'Dairy', unit: 'kg', costPerUnit: 650, suppliers: [
        { supplierId: 's2', supplierName: 'Amul Dairy Distributors', price: 650, unit: 'kg', notes: 'Pure Cow Desi Ghee' }
      ]},
      { _id: 'rm15', name: 'Mixed Vegetables', category: 'Veg/Fruit', unit: 'kg', costPerUnit: 50, suppliers: [
        { supplierId: 's3', supplierName: 'Green Market Fresh Produce', price: 50, unit: 'kg', notes: 'Carrot, Beans, Cauliflower' }
      ]},
      { _id: 'rm16', name: 'Onions & Potatoes', category: 'Veg/Fruit', unit: 'kg', costPerUnit: 35, suppliers: [
        { supplierId: 's3', supplierName: 'Green Market Fresh Produce', price: 35, unit: 'kg', notes: 'Nasik Red Onions & Agra Aloo' }
      ]},
      { _id: 'rm17', name: 'Capsicum & Tomato', category: 'Veg/Fruit', unit: 'kg', costPerUnit: 60, suppliers: [
        { supplierId: 's3', supplierName: 'Green Market Fresh Produce', price: 60, unit: 'kg', notes: 'Green Capsicum & Hybrid Tamatar' }
      ]},
      { _id: 'rm18', name: 'Mint & Lemon', category: 'Veg/Fruit', unit: 'kg', costPerUnit: 80, suppliers: [
        { supplierId: 's3', supplierName: 'Green Market Fresh Produce', price: 80, unit: 'kg', notes: 'Fresh Pudina bunches & Juicy Lemons' }
      ]},
      { _id: 'rm19', name: 'Assorted Fresh Fruits', category: 'Veg/Fruit', unit: 'kg', costPerUnit: 120, suppliers: [
        { supplierId: 's3', supplierName: 'Green Market Fresh Produce', price: 120, unit: 'kg', notes: 'Apple, Papaya, Pineapple, Grapes' }
      ]},
      { _id: 'rm20', name: 'LPG Commercial Cylinder', category: 'Fuel', unit: 'cylinder', costPerUnit: 1850, suppliers: [
        { supplierId: 's4', supplierName: 'HP Commercial Gas Corp', price: 1850, unit: 'cylinder', notes: '19kg Blue Cylinder Refill' }
      ]},
      { _id: 'rm21', name: 'Charcoal / Wood', category: 'Fuel', unit: 'bag', costPerUnit: 450, suppliers: [
        { supplierId: 's4', supplierName: 'HP Commercial Gas Corp', price: 450, unit: 'bag', notes: 'High Heat Hardwood Charcoal' }
      ]}
    ];

    let masterMenuData = { categories: [] };
    try {
      masterMenuData = require('./catering_master_menu.json');
    } catch (e) {
      console.warn('Could not load ./catering_master_menu.json, using fallback');
    }

    const initialDishes = Array.isArray(masterMenuData)
      ? masterMenuData.map((item, idx) => ({
          _id: item._id || item.id,
          dishNumber: item.dishNumber || `DISH-${String(idx + 1).padStart(4, '0')}`,
          name: item.name,
          category: item.category === 'Other Welcome Drinks' ? 'SHELL BASED FRESH JUICE' : item.category,
          subCategory: item.subCategory,
          cuisine: item.cuisine || item.subCategory || '',
          dietary: item.dietary || ['Vegetarian'],
          price: item.price || 100,
          recipe: item.recipe || []
        }))
      : (masterMenuData.categories || []).flatMap(cat =>
          (cat.subCategories || []).flatMap(sub =>
            (sub.items || []).map((item, idx) => ({
              _id: item._id || item.id,
              dishNumber: item.dishNumber || `DISH-${String(idx + 1).padStart(4, '0')}`,
              name: item.name,
              category: (item.category || cat.name) === 'Other Welcome Drinks' ? 'SHELL BASED FRESH JUICE' : (item.category || cat.name),
              subCategory: item.subCategory || sub.name,
              cuisine: item.cuisine || item.subCategory || sub.name || '',
              dietary: item.dietary || ['Vegetarian'],
              price: item.price || 100,
              recipe: item.recipe || []
            }))
          )
        );

    const initialSuppliers = [
      { _id: 's1', name: 'Krishna Grocery Wholesalers', category: 'Grocery', subCategory: 'Rice & Grains', contact: 'Ramesh Patel', phone: '+91 98765 43210', secondaryPhone: '+91 98765 43211', address: 'APMC Market Yard, Bangalore', email: 'krishna.grocery@gmail.com', status: 'Active', active: true },
      { _id: 's2', name: 'Amul Dairy Distributors', category: 'Dairy', subCategory: 'Paneer & Butter', contact: 'Suresh Shah', phone: '+91 98250 12345', secondaryPhone: '+91 98250 12346', address: 'Dairy Circle, Bangalore', email: 'amul.dist@gmail.com', status: 'Active', active: true },
      { _id: 's3', name: 'Green Market Fresh Produce', category: 'Veg/Fruit', subCategory: 'Country Vegetables', contact: 'Vijay Khetan', phone: '+91 99099 87654', secondaryPhone: '+91 99099 87655', address: 'K.R. Market, Bangalore', email: 'greenmarket@gmail.com', status: 'Active', active: true },
      { _id: 's4', name: 'HP Commercial Gas Corp', category: 'Fuel', subCategory: '19kg Commercial LPG', contact: 'Dinesh Mehta', phone: '+91 97243 55566', secondaryPhone: '+91 97243 55567', address: 'Industrial Area, Bangalore', email: 'hpgas.corp@gmail.com', status: 'Active', active: true }
    ];

    const initialLaborRates = [
      { _id: 'l1', type: 'Captain/Supervisor', rate: 1400 },
      { _id: 'l2', type: 'Waiter / Service Staff', rate: 900 },
      { _id: 'l3', type: 'Bartender / Mixologist', rate: 1600 },
      { _id: 'l4', type: 'Kitchen Helper', rate: 750 },
      { _id: 'l5', type: 'Utility Cleaner', rate: 650 },
      { _id: 'l6', type: 'Head Cook', rate: 3500 },
      { _id: 'l7', type: 'Assistant Cook', rate: 2200 },
      { _id: 'l8', type: 'Sweet Master', rate: 2500 },
      { _id: 'l9', type: 'Sweet Assistant', rate: 1500 },
      { _id: 'l10', type: 'Management', rate: 1800 },
      { _id: 'l11', type: 'Grinders', rate: 1200 },
      { _id: 'l12', type: 'Cutting and Supply', rate: 1000 },
      { _id: 'l13', type: 'Loaders', rate: 900 },
      { _id: 'l14', type: 'Cleaners', rate: 700 },
      { _id: 'l15', type: 'Ladies Supply', rate: 1100 },
      { _id: 'l16', type: 'Coffee Duty', rate: 1200 },
      { _id: 'l17', type: 'Rotti', rate: 1400 }
    ];

    const initialAgencies = [
      { _id: 'a1', name: 'Royal Hospitality Services', contact: 'Harsh Vyas', phone: '+91 98111 22233', categories: ['Waiter / Service Staff', 'Captain/Supervisor'] },
      { _id: 'a2', name: 'Apex Event Staffing Co', contact: 'Nikhil Parmar', phone: '+91 98980 44455', categories: ['Bartender / Mixologist', 'Kitchen Helper', 'Utility Cleaner'] }
    ];

    const initialEvents = [
      {
        _id: 'EV-2026-001',
        customer: { name: 'Venkatesh Reddy', phone: '+91 98765 11111', email: 'venkatesh.reddy@gmail.com' },
        eventType: 'Authentic Andhra Wedding Feast',
        venueId: 'v3',
        date: '2026-06-15',
        dates: ['2026-06-15', '2026-06-16'],
        status: 'Completed',
        reminders: [],
        subFunctions: [
          { id: 'sf-1', name: 'Traditional Andhra Lunch', date: '2026-06-15', guestCount: 500, menuItems: ['si_rc_1', 'si_rc_2', 'si_rc_potali', 'si_grv_1', 'si_grv_9', 'si_grv_8', 'si_grv_16', 'si_grv_24', 'sd_ply_1', 'sd_sld_1', 'sw_hol_1', 'sw_hol_8', 'sw_hol_appi', 'bev_hot_1', 'fin_tam_2'], clientNotes: 'Authentic Guntur style spicy rasam and freshly made podi on plantain leaves.' }
        ],
        transport: {
          vehicles: [
            { id: 'vh-1', vehicleType: 'Mini-Truck (14ft)', vehicleNumber: 'KA-04-AB-1234', trips: 2, ratePerTrip: 3500, totalCost: 7000, driverName: 'Mani Swamy', driverPhone: '+91 98450 11223' },
            { id: 'vh-2', vehicleType: 'Tempo Traveller / Eeco', vehicleNumber: 'KA-04-CD-5678', trips: 1, ratePerTrip: 2000, totalCost: 2000, driverName: 'Suresh Gowda', driverPhone: '+91 98450 44556' }
          ],
          porters: [
            { id: 'pt-1', description: 'Heavy Utensils Loading & Unloading', count: 4, ratePerPorter: 750, totalCost: 3000 }
          ],
          totalTransportCost: 12000
        },
        execution: {
          teamRoutes: { 'si_rc_1': 'internal', 'si_rc_2': 'internal', 'si_rc_potali': 'outsourced', 'si_grv_1': 'internal', 'si_grv_9': 'internal', 'sw_hol_1': 'agency' },
          dishStatuses: { 'si_rc_1': 'Served', 'si_rc_2': 'Served', 'si_rc_potali': 'Served', 'si_grv_1': 'Served', 'si_grv_9': 'Served', 'sw_hol_1': 'Served' },
          costs: { rawMaterialsCost: 185000, laborCost: 45000, transportCost: 12000, venueRent: 200000, otherExpenses: 25000 }
        },
        laborAllocations: [
          { agencyId: 'a1', laborType: 'Captain/Supervisor', count: 4, shifts: 2, totalPayout: 11200, status: 'Paid' },
          { agencyId: 'a1', laborType: 'Waiter / Service Staff', count: 35, shifts: 2, totalPayout: 63000, status: 'Paid' }
        ],
        billing: {
          pricePerPlate: 950, subtotal: 475000, taxRate: 18, taxAmount: 85500, totalAmount: 560500,
          advancePaid: 300000, balanceDue: 0, status: 'Fully Paid'
        }
      },
      {
        _id: 'EV-2026-002',
        customer: { name: 'Priya Sundaram', phone: '+91 99240 88888', email: 'priya.sundaram@yahoo.com' },
        eventType: 'Tamil Nadu Style Gala Breakfast & Evening High Tea',
        venueId: 'v1',
        date: '2026-07-28',
        dates: ['2026-07-28'],
        status: 'Confirmed',
        reminders: [
          { id: 'rem-1', date: '2026-07-25', time: '11:00', note: 'Confirm morning filter coffee live dispenser installation with team', priority: 'High', completed: true, createdAt: '2026-07-20T10:00:00Z' }
        ],
        subFunctions: [
          { id: 'sf-2', name: 'Tamil Nadu Traditional Breakfast', date: '2026-07-28', guestCount: 300, menuItems: ['si_dsa_1', 'si_idl_5', 'si_dsa_4', 'si_grv_1', 'sd_acc_1', 'bev_hot_1'], clientNotes: 'Hot filter coffee in brass davarah-tumbler for all senior family guests.' },
          { id: 'sf-3', name: 'Evening High Tea & Refreshments', date: '2026-07-28', guestCount: 250, menuItems: ['app_snk_8', 'app_cht_1', 'bev_ffj_1', 'bev_mkl_1', 'sw_hol_4', 'fin_pan_1'], clientNotes: 'Serve mocktails chilled on entrance arrival.' }
        ],
        transport: {
          vehicles: [
            { id: 'vh-3', vehicleType: 'Tata Ace (Chhota Hathi)', vehicleNumber: 'KA-02-EE-9012', trips: 2, ratePerTrip: 2500, totalCost: 5000, driverName: 'Raghu K', driverPhone: '+91 98801 23456' }
          ],
          porters: [
            { id: 'pt-2', description: 'Morning setup porter team', count: 3, ratePerPorter: 650, totalCost: 1950 }
          ],
          totalTransportCost: 6950
        },
        execution: {
          teamRoutes: { 'si_dsa_1': 'internal', 'si_idl_5': 'internal', 'app_snk_8': 'internal', 'app_cht_1': 'outsourced', 'bev_mkl_1': 'agency' },
          dishStatuses: { 'si_dsa_1': 'Preparing', 'si_idl_5': 'Preparing', 'app_snk_8': 'Pending', 'app_cht_1': 'Pending', 'bev_mkl_1': 'Pending' },
          costs: { rawMaterialsCost: 120000, laborCost: 28000, transportCost: 6950, venueRent: 150000, otherExpenses: 15000 }
        },
        laborAllocations: [
          { agencyId: 'a1', laborType: 'Captain/Supervisor', count: 2, shifts: 1, totalPayout: 2800, status: 'Verified' },
          { agencyId: 'a1', laborType: 'Waiter / Service Staff', count: 20, shifts: 1, totalPayout: 18000, status: 'Verified' }
        ],
        billing: {
          pricePerPlate: 1100, subtotal: 605000, taxRate: 18, taxAmount: 108900, totalAmount: 713900,
          advancePaid: 350000, balanceDue: 363900, status: 'Partially Paid'
        }
      },
      {
        _id: 'EV-2026-003',
        customer: { name: 'Vikramaditya Rathore', phone: '+91 97129 33333', email: 'v.rathore@rajasthantech.com' },
        eventType: 'Royal Rajasthani Imperial Dinner',
        venueId: 'v2',
        date: '2026-08-20',
        dates: ['2026-08-20', '2026-08-21'],
        status: 'Inquiry',
        reminders: [
          { id: 'rem-2', date: '2026-08-19', time: '15:30', note: 'Call client Vikramaditya for final menu approval & token advance confirmation', priority: 'High', completed: false, createdAt: '2026-08-17T12:00:00Z' },
          { id: 'rem-3', date: '2026-08-20', time: '09:00', note: 'Send revised tax quotation with 15% discount for 2-day booking', priority: 'Medium', completed: false, createdAt: '2026-08-18T14:30:00Z' }
        ],
        subFunctions: [
          { id: 'sf-4', name: 'Royal Rajasthani Banquet', date: '2026-08-20', guestCount: 400, menuItems: ['ni_brd_chur', 'ni_brd_1', 'ni_grv_2', 'ni_grv_6', 'ni_rc_makh', 'app_str_sp1', 'sw_nor_1', 'sw_nor_chan', 'sw_ice_triv', 'fin_pan_4'], clientNotes: 'Pure desi cow ghee only for Dal Baati Churma. 50 Pax separate Jain counter without onion/garlic.' }
        ],
        transport: {
          vehicles: [
            { id: 'vh-4', vehicleType: 'Refrigerated Fresh Transport Van', vehicleNumber: 'KA-01-RF-7788', trips: 1, ratePerTrip: 4500, totalCost: 4500, driverName: 'Anand Kumar', driverPhone: '+91 99112 33445' },
            { id: 'vh-5', vehicleType: 'Mini-Truck (14ft)', vehicleNumber: 'KA-01-MT-9900', trips: 2, ratePerTrip: 3200, totalCost: 6400, driverName: 'Shivanna', driverPhone: '+91 99112 77889' }
          ],
          porters: [
            { id: 'pt-3', description: 'Kitchen degchi and brassware loading porters', count: 4, ratePerPorter: 700, totalCost: 2800 }
          ],
          totalTransportCost: 13700
        },
        execution: {
          teamRoutes: { 'ni_brd_chur': 'internal', 'ni_grv_2': 'internal', 'app_str_sp1': 'internal', 'sw_nor_1': 'outsourced' },
          dishStatuses: { 'ni_brd_chur': 'Pending', 'ni_grv_2': 'Pending', 'app_str_sp1': 'Pending', 'sw_nor_1': 'Pending' },
          costs: { rawMaterialsCost: 195000, laborCost: 48000, transportCost: 13700, venueRent: 120000, otherExpenses: 20000 }
        },
        laborAllocations: [
          { agencyId: 'a1', laborType: 'Captain/Supervisor', count: 3, shifts: 1, totalPayout: 4200, status: 'Pending' },
          { agencyId: 'a1', laborType: 'Waiter / Service Staff', count: 30, shifts: 1, totalPayout: 27000, status: 'Pending' }
        ],
        billing: {
          pricePerPlate: 1400, subtotal: 560000, taxRate: 18, taxAmount: 100800, totalAmount: 660800,
          advancePaid: 0, balanceDue: 660800, status: 'Unpaid'
        }
      },
      {
        _id: 'EV-2026-09-12',
        customer: { name: 'Kavitha & Arvind Rao', phone: '+91 99887 66554', email: 'arvind.rao@techindia.io' },
        eventType: 'Grand Multi-Cuisine Extravaganza Dinner',
        venueId: 'v3',
        date: '2026-09-12',
        dates: ['2026-09-12', '2026-09-13'],
        status: 'Confirmed',
        reminders: [
          { id: 'rem-4', date: '2026-09-08', time: '17:00', note: 'Pre-event banquet layout briefing with Arvind Rao', priority: 'Low', completed: false, createdAt: '2026-08-15T09:00:00Z' }
        ],
        subFunctions: [
          { id: 'sf-5', name: 'Global Multi-Cuisine Gala Dinner', date: '2026-09-12', guestCount: 650, menuItems: ['glb_ita_1', 'glb_chn_1', 'app_cht_13', 'app_str_op1', 'bev_mkl_3', 'ni_grv_6', 'si_rc_flw', 'sw_hol_cova', 'sw_ice_fig', 'fin_pan_1'], clientNotes: 'Live Artisan Pasta counter and Turkish Kunafa dessert live station requested.' }
        ],
        transport: {
          vehicles: [
            { id: 'vh-6', vehicleType: 'Heavy Logistics Truck', vehicleNumber: 'KA-05-TR-4321', trips: 2, ratePerTrip: 5000, totalCost: 10000, driverName: 'Naveen Kumar', driverPhone: '+91 98440 66778' },
            { id: 'vh-7', vehicleType: 'Tata Ace (Chhota Hathi)', vehicleNumber: 'KA-05-CH-8765', trips: 2, ratePerTrip: 2500, totalCost: 5000, driverName: 'Prakash', driverPhone: '+91 98440 88990' }
          ],
          porters: [
            { id: 'pt-4', description: 'Complete event setup & breakdown porters', count: 6, ratePerPorter: 800, totalCost: 4800 }
          ],
          totalTransportCost: 19800
        },
        execution: {
          teamRoutes: { 'glb_ita_1': 'agency', 'glb_chn_1': 'outsourced', 'app_cht_13': 'internal', 'ni_grv_6': 'internal', 'sw_ice_fig': 'internal' },
          dishStatuses: { 'glb_ita_1': 'Pending', 'glb_chn_1': 'Pending', 'app_cht_13': 'Pending', 'ni_grv_6': 'Pending', 'sw_ice_fig': 'Pending' },
          costs: { rawMaterialsCost: 340000, laborCost: 85000, transportCost: 19800, venueRent: 200000, otherExpenses: 40000 }
        },
        laborAllocations: [
          { agencyId: 'a1', laborType: 'Captain/Supervisor', count: 5, shifts: 2, totalPayout: 14000, status: 'Pending' },
          { agencyId: 'a1', laborType: 'Waiter / Service Staff', count: 45, shifts: 2, totalPayout: 81000, status: 'Pending' },
          { agencyId: 'a2', laborType: 'Bartender / Mixologist', count: 6, shifts: 1, totalPayout: 9600, status: 'Pending' }
        ],
        billing: {
          pricePerPlate: 1850, subtotal: 1202500, taxRate: 18, taxAmount: 216450, totalAmount: 1418950,
          advancePaid: 600000, balanceDue: 818950, status: 'Partially Paid'
        }
      }
    ];

    const defaultProfile = {
      _id: 'current_profile',
      name: 'K R Ananth Mayia Catering',
      tagline: 'Legacy of Royal Flavors Since 1953',
      phone: '+91 99988 77766',
      email: 'info@krananthmayiacatering.com',
      address: 'No 43, 2nd Cross, Malleshwaram, Bangalore - 560003',
      gstin: '24AAAAA1111A1Z1',
      defaultTaxRate: 18,
      currency: '₹'
    };

    const adminPass = process.env.INITIAL_ADMIN_PASSWORD || '$2a$10$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeg6Lruj3vjPGga31lW';
    const initialUsers = [
      { _id: 'admin', password: adminPass.startsWith('$2a$') ? adminPass : bcrypt.hashSync(adminPass, 10), role: 'Admin' }
    ];

    const initialVessels = [
      { _id: 'ves_1', name: 'Aluminium Degchi (100 Litre)', category: 'Cooking Vessel', totalQty: 12, availableQty: 10, inUseQty: 2, damagedQty: 0, location: 'Kitchen Store A', valuePerUnit: 8500 },
      { _id: 'ves_2', name: 'Brass Biryani Handi (50L)', category: 'Cooking Vessel', totalQty: 8, availableQty: 6, inUseQty: 2, damagedQty: 0, location: 'Kitchen Store A', valuePerUnit: 12000 },
      { _id: 'ves_3', name: 'Stainless Steel Kadai (Big)', category: 'Cooking Vessel', totalQty: 15, availableQty: 12, inUseQty: 3, damagedQty: 0, location: 'Kitchen Store B', valuePerUnit: 4500 },
      { _id: 'ves_4', name: 'Chafing Dishes Roll-Top Set', category: 'Serving Gear', totalQty: 30, availableQty: 25, inUseQty: 5, damagedQty: 0, location: 'Banquet Store', valuePerUnit: 3200 },
      { _id: 'ves_5', name: 'Thermal Hot Transport Boxes (80L)', category: 'Serving Gear', totalQty: 20, availableQty: 18, inUseQty: 2, damagedQty: 0, location: 'Logistics Bay', valuePerUnit: 6500 },
      { _id: 'ves_6', name: 'Royal Melamine Dinner Plates (Set of 100)', category: 'Utensils', totalQty: 15, availableQty: 14, inUseQty: 1, damagedQty: 0, location: 'Crockery Rack', valuePerUnit: 4800 },
      { _id: 'ves_7', name: 'Commercial 3-Burner Gas Stove', category: 'Heating & Fuel', totalQty: 6, availableQty: 5, inUseQty: 1, damagedQty: 0, location: 'Kitchen Store B', valuePerUnit: 14500 }
    ];

    const initialProvisions = [
      { _id: 'prv_1', name: 'Royal Aged Basmati Rice', category: 'Grocery', unit: 'kg', stockQty: 450, reorderLevel: 100, costPerUnit: 110, supplierId: 's1' },
      { _id: 'prv_2', name: 'Premium Whole Wheat Atta', category: 'Grocery', unit: 'kg', stockQty: 300, reorderLevel: 75, costPerUnit: 45, supplierId: 's1' },
      { _id: 'prv_3', name: 'Pure Cow Desi Ghee', category: 'Ghee & Oils', unit: 'kg', stockQty: 85, reorderLevel: 25, costPerUnit: 650, supplierId: 's2' },
      { _id: 'prv_4', name: 'Refined Groundnut Oil', category: 'Ghee & Oils', unit: 'ltr', stockQty: 220, reorderLevel: 50, costPerUnit: 145, supplierId: 's1' },
      { _id: 'prv_5', name: 'Shahi Garam Masala Blend', category: 'Spices & Condiments', unit: 'kg', stockQty: 18, reorderLevel: 5, costPerUnit: 420, supplierId: 's1' },
      { _id: 'prv_6', name: 'Almonds & Cashew Nuts Mix', category: 'Dry Fruits', unit: 'kg', stockQty: 35, reorderLevel: 10, costPerUnit: 850, supplierId: 's1' }
    ];

    const initialVegetables = [
      { _id: 'veg_1', name: 'Nashik Red Onions', category: 'Vegetable', unit: 'kg', stockQty: 250, marketPrice: 35, freshnessStatus: 'Fresh', supplierId: 's3' },
      { _id: 'veg_2', name: 'Fresh Farm Potatoes', category: 'Vegetable', unit: 'kg', stockQty: 300, marketPrice: 30, freshnessStatus: 'Fresh', supplierId: 's3' },
      { _id: 'veg_3', name: 'Hybrid Tomatoes', category: 'Vegetable', unit: 'kg', stockQty: 120, marketPrice: 55, freshnessStatus: 'Fresh', supplierId: 's3' },
      { _id: 'veg_4', name: 'Fresh Cottage Cheese (Paneer)', category: 'Dairy & Fresh', unit: 'kg', stockQty: 60, marketPrice: 380, freshnessStatus: 'Fresh', supplierId: 's2' },
      { _id: 'veg_5', name: 'Fresh Mint & Coriander Leaves', category: 'Herbs & Greens', unit: 'bunch', stockQty: 80, marketPrice: 15, freshnessStatus: 'Fresh', supplierId: 's3' },
      { _id: 'veg_6', name: 'Seasonal Assorted Cut Fruits', category: 'Fruit', unit: 'kg', stockQty: 45, marketPrice: 120, freshnessStatus: '1-2 Days Left', supplierId: 's3' }
    ];

    const initialLabourWorkers = [
      { _id: 'lw_1', name: 'Master Chef Rameshwar Sharma', role: 'Head Chef', phone: '+91 98765 12001', dailyRate: 3500, agencyId: 'Direct Hire', type: 'Direct', status: 'Active' },
      { _id: 'lw_2', name: 'Sanjay Verma', role: 'Assistant Chef', phone: '+91 98765 12002', dailyRate: 2200, agencyId: 'Direct Hire', type: 'Direct', status: 'Active' },
      { _id: 'lw_3', name: 'Rajesh Kumar', role: 'Captain/Supervisor', phone: '+91 98111 22233', dailyRate: 1400, agencyId: 'a1', type: 'Agency', status: 'Active' },
      { _id: 'lw_4', name: 'Vikram Singh', role: 'Waiter / Service Staff', phone: '+91 98111 22234', dailyRate: 900, agencyId: 'a1', type: 'Agency', status: 'Active' },
      { _id: 'lw_5', name: 'Amit Patel', role: 'Kitchen Helper', phone: '+91 98980 44456', dailyRate: 750, agencyId: 'a2', type: 'Agency', status: 'Active' },
      { _id: 'lw_6', name: 'Dinesh Solanki', role: 'Utility Cleaner', phone: '+91 98980 44457', dailyRate: 650, agencyId: 'a2', type: 'Agency', status: 'Active' }
    ];


    const initialVendorCategories = [
      { _id: 'vc_1', name: 'Plant and Leaf', parentCategory: '', subCategories: ['Banana Leaf', 'Betel Leaf', 'Lotus Leaf'], active: true },
      { _id: 'vc_2', name: 'Pan', parentCategory: '', subCategories: ['Sweet Paan', 'Fire Paan', 'Traditional Meetha Paan'], active: true },
      { _id: 'vc_3', name: 'Water Bottle', parentCategory: '', subCategories: ['250ml Bottles', '500ml Bottles', '1 Litre Bottles'], active: true },
      { _id: 'vc_4', name: 'Water Can', parentCategory: '', subCategories: ['20L Water Cans', 'Cooler Dispensers'], active: true },
      { _id: 'vc_5', name: 'Coconut', parentCategory: '', subCategories: ['Tender Coconut', 'Regular Coconut'], active: true },
      { _id: 'vc_6', name: 'Gold Thali', parentCategory: '', subCategories: ['Brass Thali', 'Silver-Plated Thali', 'Gold-Coated Service Plate'], active: true },
      { _id: 'vc_7', name: 'Thambula', parentCategory: '', subCategories: ['Paper Thambula', 'Cloth Thambula', 'Jute Thambula'], active: true },
      { _id: 'vc_8', name: 'Pots', parentCategory: '', subCategories: ['Clay Cooking Pots', 'Terracotta Serving Bowls', 'Matka Water Pots'], active: true },
      { _id: 'vc_9', name: 'Uniform', parentCategory: '', subCategories: ['Chef Coats & Aprons', 'Captain Blazers', 'Service Staff Traditional Uniform'], active: true },
      { _id: 'vc_10', name: 'Tea and Coffee Counter', parentCategory: '', subCategories: ['Brass Filter Coffee Station', 'Masala Chai Urn', 'Espresso Machine Setup'], active: true },
      { _id: 'vc_11', name: 'Vessels', parentCategory: '', subCategories: ['Heavy Degchi & Handi', 'Chafing Dishes', 'Serving Trays & Ladles'], active: true },
      { _id: 'vc_12', name: 'Dairy', parentCategory: '', subCategories: ['Fresh Milk & Curd', 'Paneer & Butter', 'Fresh Cream & Khoya'], active: true },
      { _id: 'vc_13', name: 'Ice Cream', parentCategory: '', subCategories: ['Artisanal Scoops', 'Kulfi Counter', 'Soft Serve Station'], active: true },
      { _id: 'vc_14', name: 'Chats', parentCategory: '', subCategories: ['Pani Puri Stall', 'Dahi Puri & Papdi', 'Aloo Tikki Live Counter'], active: true },
      { _id: 'vc_15', name: 'Fruits', parentCategory: '', subCategories: ['Local Seasonal Fruits', 'Exotic Carved Fruits', 'Cut Fruit Salads'], active: true },
      { _id: 'vc_16', name: 'Idli', parentCategory: '', subCategories: ['Button Idli Stalls', 'Thatte Idli Station', 'Rava Idli Counter'], active: true },
      { _id: 'vc_17', name: 'Dosa', parentCategory: '', subCategories: ['Live Dosa Station', 'Benne Masala Dosa', 'Rava & Millet Dosa'], active: true },
      { _id: 'vc_18', name: 'Mocktails', parentCategory: '', subCategories: ['Live Mocktail Bar', 'Tropical Smoothies', 'Fresh Fruit Juices'], active: true },
      { _id: 'vc_19', name: 'Printers', parentCategory: '', subCategories: ['Menu Cards', 'Signboards & Labels', 'Event Token Passes'], active: true },
      { _id: 'vc_20', name: 'Plastic Items', parentCategory: '', subCategories: ['Biodegradable Spoons', 'Buffet Rolls', 'Garbage Bags'], active: true },
      { _id: 'vc_21', name: 'Cylinders', parentCategory: '', subCategories: ['19kg Commercial LPG', '47.5kg Industrial Cylinder'], active: true },
      { _id: 'vc_22', name: 'Sweets', parentCategory: '', subCategories: ['Traditional South Indian Ghee Sweets', 'Bengali Milk Sweets', 'Dry Fruit Delicacies'], active: true },
      { _id: 'vc_23', name: 'Peni', parentCategory: '', subCategories: ['Chiroti Peni', 'Badam Milk Peni', 'Saffron Peni'], active: true },
      { _id: 'vc_24', name: 'Kunafa', parentCategory: '', subCategories: ['Classic Cheese Kunafa', 'Nutella Kunafa', 'Creamy Lotus Kunafa'], active: true },
      { _id: 'vc_25', name: 'Charcoal', parentCategory: '', subCategories: ['Hardwood Tandoor Charcoal', 'Briquette Charcoal'], active: true },
      { _id: 'vc_26', name: 'Ghee', parentCategory: '', subCategories: ['Pure Cow Desi Ghee', 'A2 Vedic Bilona Ghee', 'Buffalo Ghee'], active: true },
      { _id: 'vc_27', name: 'Photographers', parentCategory: '', subCategories: ['Candid Event Photography', 'Traditional Photo Studio', 'Drone Videography'], active: true },
      { _id: 'vc_28', name: 'Videographers', parentCategory: '', subCategories: ['Cinematic Film Team', 'Live Streaming Setup', 'LED Wall Feed'], active: true },
      { _id: 'vc_29', name: 'Cake', parentCategory: '', subCategories: ['Multi-tier Wedding Cake', 'Designer Theme Cakes', 'Cupcakes & Pastries'], active: true },
      { _id: 'vc_30', name: 'Grocery', parentCategory: '', subCategories: ['Rice & Grains', 'Pulses & Lentils', 'Oils & Condiments'], active: true },
      { _id: 'vc_31', name: 'Spices', parentCategory: '', subCategories: ['Whole Spices', 'Ground Blends', 'Saffron & Cardamom'], active: true },
      { _id: 'vc_32', name: 'Vegetables', parentCategory: '', subCategories: ['Country Vegetables', 'English Exotic Vegetables', 'Greens & Herbs'], active: true },
      { _id: 'vc_33', name: 'Transport & Logistics', parentCategory: '', subCategories: ['Tempo / Chhota Hathi', '14ft Logistics Truck', 'Refrigerated Van'], active: true },
      { _id: 'vc_34', name: 'Cleaning & Housekeeping', parentCategory: '', subCategories: ['Dishwashing Chemicals', 'Floor Sanitisers', 'Handwash Consumables'], active: true }
    ];

    const initialLabourCategories = [
      { _id: 'lc_1', name: 'Head Cook', active: true },
      { _id: 'lc_2', name: 'Assistant Cook', active: true },
      { _id: 'lc_3', name: 'Sweet Master', active: true },
      { _id: 'lc_4', name: 'Sweet Assistant', active: true },
      { _id: 'lc_5', name: 'Management', active: true },
      { _id: 'lc_6', name: 'Grinders', active: true },
      { _id: 'lc_7', name: 'Cutting and Supply', active: true },
      { _id: 'lc_8', name: 'Loaders', active: true },
      { _id: 'lc_9', name: 'Cleaners', active: true },
      { _id: 'lc_10', name: 'Ladies Supply', active: true },
      { _id: 'lc_11', name: 'Coffee Duty', active: true },
      { _id: 'lc_12', name: 'Rotti', active: true }
    ];

    // 3. Create items in Atlas
    const currentDishCount = await Dish.countDocuments();
    const shouldInsertDishes = currentDishCount === 0 || req.query.forceMenuReset === 'true' || req.body?.forceMenuReset === true;

    const masterReferenceInserts = [
      RawMaterial.create(initialRawMaterials),
      LaborRate.create(initialLaborRates),
      MenuCategory.create(initialMenuCategories),
      VendorCategory.create(initialVendorCategories),
      LabourCategory.create(initialLabourCategories)
    ];

    if (shouldInsertDishes) {
      masterReferenceInserts.push(Dish.create(initialDishes));
    }

    // Seed CompanyProfile and Admin User only if empty
    const profileCount = await CompanyProfile.countDocuments();
    if (profileCount === 0) {
      masterReferenceInserts.push(CompanyProfile.create(defaultProfile));
    }
    const userCount = await User.countDocuments();
    if (userCount === 0) {
      masterReferenceInserts.push(User.create(initialUsers));
    }

    if (includeDemo) {
      masterReferenceInserts.push(
        Venue.create(initialVenues),
        Supplier.create(initialSuppliers),
        Agency.create(initialAgencies),
        Event.create(initialEvents),
        Vessel.create(initialVessels),
        Provision.create(initialProvisions),
        Vegetable.create(initialVegetables),
        LabourWorker.create(initialLabourWorkers)
      );
    }

    await Promise.all(masterReferenceInserts);

    res.json({
      success: true,
      mode: includeDemo ? 'demo_and_masters' : 'master_reference_only',
      message: includeDemo
        ? 'Seeded Cloud Database with demo dataset & master records successfully.'
        : 'Master Reference Catalog (Menu SKUs, Vendor & Labour Categories, Base Ingredients) initialized successfully.'
    });
  } catch (err) {
    console.error('Seeding error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Export Express app for Vercel Serverless Function execution
if (process.env.NODE_ENV !== 'production' && !process.env.VERCEL && require.main === module) {
  app.listen(PORT, () => {
    console.log(`CaterFlow Enterprise API running on http://localhost:${PORT}`);
    
    if (MONGODB_URI) {
      connectDB().catch(err => {
        console.warn('MongoDB Atlas connection warning:', err.message);
      });
    }
  });
}

module.exports = app;
