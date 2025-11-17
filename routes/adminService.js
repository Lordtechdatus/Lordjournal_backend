const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { pool } = require('./pool');

// JWT Secret - In production, use environment variables
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this-in-production';
const JWT_EXPIRES_IN = '7d';

class AdminService {
  
  // Create a new admin
  static async createAdmin(email, password, role = 'admin') {
    try {
      // Check if admin already exists
      const existingAdmin = await this.findAdminByEmail(email);
      if (existingAdmin) {
        throw new Error('Admin already exists with this email');
      }

      // Hash password
      const saltRounds = 12;
      const passwordHash = await bcrypt.hash(password, saltRounds);

      // Insert admin into database
      const query = 'INSERT INTO admins (email, password_hash, role) VALUES (?, ?, ?)';
      
      return new Promise((resolve, reject) => {
        pool.query(query, [email.toLowerCase(), passwordHash, role], (error, results) => {
          if (error) {
            reject(error);
          } else {
            resolve({
              id: results.insertId,
              email: email.toLowerCase(),
              role: role,
              is_active: true,
              created_at: new Date()
            });
          }
        });
      });
    } catch (error) {
      throw error;
    }
  }

  // Find admin by email
  static async findAdminByEmail(email) {
    const query = 'SELECT * FROM admins WHERE email = ? AND is_active = TRUE';
    
    return new Promise((resolve, reject) => {
      pool.query(query, [email.toLowerCase()], (error, results) => {
        if (error) {
          reject(error);
        } else {
          resolve(results.length > 0 ? results[0] : null);
        }
      });
    });
  }

  // Find admin by ID
  static async findAdminById(id) {
    const query = 'SELECT id, email, role, is_active, created_at, updated_at, last_login_at FROM admins WHERE id = ? AND is_active = TRUE';
    
    return new Promise((resolve, reject) => {
      pool.query(query, [id], (error, results) => {
        if (error) {
          reject(error);
        } else {
          resolve(results.length > 0 ? results[0] : null);
        }
      });
    });
  }

  // Authenticate admin
  static async authenticateAdmin(email, password) {
    try {
      const admin = await this.findAdminByEmail(email);
      if (!admin) {
        return null;
      }

      const isValidPassword = await bcrypt.compare(password, admin.password_hash);
      if (!isValidPassword) {
        return null;
      }

      // Update last login
      await this.updateLastLogin(admin.id);

      // Return admin without password hash
      const { password_hash, ...adminWithoutPassword } = admin;
      return adminWithoutPassword;
    } catch (error) {
      throw error;
    }
  }

  // Update last login timestamp
  static async updateLastLogin(adminId) {
    const query = 'UPDATE admins SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?';
    
    return new Promise((resolve, reject) => {
      pool.query(query, [adminId], (error, results) => {
        if (error) {
          reject(error);
        } else {
          resolve(results);
        }
      });
    });
  }

  // Update admin profile
  static async updateAdmin(adminId, updates) {
    try {
      const allowedUpdates = ['email', 'role'];
      const updateFields = [];
      const updateValues = [];

      Object.keys(updates).forEach(key => {
        if (allowedUpdates.includes(key)) {
          updateFields.push(`${key} = ?`);
          updateValues.push(key === 'email' ? updates[key].toLowerCase() : updates[key]);
        }
      });

      if (updateFields.length === 0) {
        throw new Error('No valid fields to update');
      }

      updateValues.push(adminId);
      const query = `UPDATE admins SET ${updateFields.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE id = ?`;

      return new Promise((resolve, reject) => {
        pool.query(query, updateValues, (error, results) => {
          if (error) {
            reject(error);
          } else {
            resolve(results.affectedRows > 0);
          }
        });
      });
    } catch (error) {
      throw error;
    }
  }

  // Change admin password
  static async changePassword(adminId, oldPassword, newPassword) {
    try {
      const admin = await this.findAdminById(adminId);
      if (!admin) {
        throw new Error('Admin not found');
      }

      // Get admin with password hash for verification
      const adminWithPassword = await this.findAdminByEmail(admin.email);
      const isValidOldPassword = await bcrypt.compare(oldPassword, adminWithPassword.password_hash);
      
      if (!isValidOldPassword) {
        throw new Error('Current password is incorrect');
      }

      const saltRounds = 12;
      const newPasswordHash = await bcrypt.hash(newPassword, saltRounds);

      const query = 'UPDATE admins SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?';
      
      return new Promise((resolve, reject) => {
        pool.query(query, [newPasswordHash, adminId], (error, results) => {
          if (error) {
            reject(error);
          } else {
            resolve(results.affectedRows > 0);
          }
        });
      });
    } catch (error) {
      throw error;
    }
  }

  // Deactivate admin account
  static async deactivateAdmin(adminId) {
    const query = 'UPDATE admins SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP WHERE id = ?';
    
    return new Promise((resolve, reject) => {
      pool.query(query, [adminId], (error, results) => {
        if (error) {
          reject(error);
        } else {
          resolve(results.affectedRows > 0);
        }
      });
    });
  }

  // Get all admins (for super admin only)
  static async getAllAdmins() {
    const query = 'SELECT id, email, role, is_active, created_at, updated_at, last_login_at FROM admins ORDER BY created_at DESC';
    
    return new Promise((resolve, reject) => {
      pool.query(query, (error, results) => {
        if (error) {
          reject(error);
        } else {
          resolve(results);
        }
      });
    });
  }

  // Generate JWT token for admin
  static generateToken(admin) {
    return jwt.sign(
      { 
        id: admin.id, 
        email: admin.email,
        role: admin.role,
        type: 'admin'
      }, 
      JWT_SECRET, 
      { expiresIn: JWT_EXPIRES_IN }
    );
  }

  // Verify JWT token
  static verifyToken(token) {
    try {
      return jwt.verify(token, JWT_SECRET);
    } catch (error) {
      throw new Error('Invalid token');
    }
  }
}

module.exports = AdminService;
