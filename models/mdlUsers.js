// models/mdlUsers.js
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

// Definición de roles y sus permisos específicos
const ROLES = {
  ROOT: {
    name: 'Root',
    level: 4,
    permissions: ['*'] // Todos los permisos
  },
  ADMIN: {
    name: 'Admin',
    level: 3,
    permissions: [
      'users.read', 
      'users.create', 
      'users.update',
      'categories.read',
      'categories.create',
      'categories.update', 
      'categories.delete',
      'articles.read',
      'articles.create',
      'articles.update',
      'articles.delete',
      'articles.comment'
    ]
  },
  MODERATOR: {
    name: 'Moderator',
    level: 2,
    permissions: [
      'categories.read', 
      'categories.update', 
      'articles.read',
      'articles.create',
      'articles.update',
      'articles.delete',
      'articles.comment'
    ]
  },
  USER: {
    name: 'User',
    level: 1,
    permissions: [
      'articles.read', 
      'categories.read',
      'articles.comment'
    ]
  },
  GUEST: {
    name: 'Guest',
    level: 0,
    permissions: [
      'articles.read', 
      'categories.read'
    ]
  }
};

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: [true, 'Name is required'],
    trim: true,
    minlength: [2, 'Name must be at least 2 characters'],
    maxlength: [50, 'Name cannot exceed 50 characters']
  },
  email: {
    type: String,
    required: [true, 'Email is required'],
    unique: true,
    trim: true,
    lowercase: true,
    // Regex más flexible que permite dominios como .local, .localhost, etc.
    match: [/^\w+([.-]?\w+)*@\w+([.-]?\w+)*(\.\w{2,10})+$/, 'Please enter a valid email']
  },
  password: {
    type: String,
    required: [true, 'Password is required'],
    minlength: [6, 'Password must be at least 6 characters']
  },
  role: {
    type: String,
    enum: Object.keys(ROLES),
    default: 'USER'
  },
  isActive: {
    type: Boolean,
    default: true
  },
  lastLogin: {
    type: Date,
    default: null
  },
  loginAttempts: {
    type: Number,
    default: 0
  },
  lockedUntil: {
    type: Date,
    default: null
  }
}, {
  timestamps: true
});

// Índices para optimización
userSchema.index({ email: 1 });
userSchema.index({ role: 1 });

// Validación personalizada para emails (más robusta)
userSchema.path('email').validate(function(email) {
  // Permitir emails de desarrollo/testing
  const testEmails = [
    'root@system.local',
    'admin@system.local', 
    'admin@system.com',
    'test@localhost'
  ];
  
  if (testEmails.includes(email)) {
    return true;
  }
  
  // Para otros emails, usar validación estándar más flexible
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
}, 'Please enter a valid email address');

// Hash password antes de guardar
userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  
  try {
    const salt = await bcrypt.genSalt(parseInt(process.env.BCRYPT_ROUNDS) || 12);
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (error) {
    next(error);
  }
});

// Método para comparar contraseñas
userSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// Método para obtener información del rol
userSchema.methods.getRoleInfo = function() {
  return ROLES[this.role] || ROLES.GUEST;
};

// Método para verificar permisos específicos
userSchema.methods.hasPermission = function(permission) {
  const roleInfo = this.getRoleInfo();
  
  // ROOT tiene todos los permisos
  if (roleInfo.permissions.includes('*')) {
    return true;
  }
  
  // Verificar permiso específico
  if (roleInfo.permissions.includes(permission)) {
    return true;
  }
  
  // Verificar permisos con wildcard (ej: articles.*)
  const permissionParts = permission.split('.');
  if (permissionParts.length === 2) {
    const wildcardPermission = permissionParts[0] + '.*';
    if (roleInfo.permissions.includes(wildcardPermission)) {
      return true;
    }
  }
  
  return false;
};

// Método para verificar nivel mínimo de rol
userSchema.methods.hasMinRoleLevel = function(minLevel) {
  return this.getRoleInfo().level >= minLevel;
};

// Verificar si la cuenta está bloqueada
userSchema.methods.isLocked = function() {
  return !!(this.lockedUntil && this.lockedUntil > Date.now());
};

// Incrementar intentos de login fallidos
userSchema.methods.incLoginAttempts = function() {
  // Si estaba bloqueado pero el tiempo ya pasó, resetear
  if (this.lockedUntil && this.lockedUntil < Date.now()) {
    return this.updateOne({
      $unset: { lockedUntil: 1 },
      $set: { loginAttempts: 1 }
    });
  }
  
  const updates = { $inc: { loginAttempts: 1 } };
  
  // Si alcanza 5 intentos fallidos, bloquear por 2 horas
  if (this.loginAttempts + 1 >= 5 && !this.isLocked()) {
    updates.$set = { lockedUntil: Date.now() + 2 * 60 * 60 * 1000 }; // 2 horas
  }
  
  return this.updateOne(updates);
};

// Resetear intentos de login
userSchema.methods.resetLoginAttempts = function() {
  return this.updateOne({
    $unset: { loginAttempts: 1, lockedUntil: 1 },
    $set: { lastLogin: new Date() }
  });
};

module.exports = mongoose.model('Users', userSchema);