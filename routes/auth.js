const express = require('express');
const { body, validationResult } = require('express-validator');
const UserService = require('./userService');
const { authenticateToken } = require('./authMiddleware');
const { OAuth2Client } = require('google-auth-library');

const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

const isProduction = process.env.NODE_ENV === 'production';
const COOKIE_NAME = 'token';
const COOKIE_DOMAIN = process.env.COOKIE_DOMAIN || undefined;
const cookieOptions = {
  httpOnly: true,
  sameSite: 'lax',
  secure: isProduction,
  domain: COOKIE_DOMAIN,
  path: '/',
  maxAge: 7 * 24 * 60 * 60 * 1000
};

const router = express.Router();

// Validation middleware
const validateRegistration = [
  body('email')
    .isEmail()
    .normalizeEmail()
    .withMessage('Please provide a valid email address'),
  body('password')
    .isLength({ min: 6 })
    .withMessage('Password must be at least 6 characters long')
    .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)/)
    .withMessage('Password must contain at least one lowercase letter, one uppercase letter, and one number'),
  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Password confirmation does not match password');
      }
      return true;
    })
];

const validateLogin = [
  body('email')
    .isEmail()
    .normalizeEmail()
    .withMessage('Please provide a valid email address'),
  body('password')
    .notEmpty()
    .withMessage('Password is required')
];

// User registration
router.post('/register', validateRegistration, async (req, res) => {
  try {
    // Check for validation errors
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(422).json({ 
        error: 'Validation failed', 
        details: errors.array() 
      });
    }

    const { email, password } = req.body;

    // Create user
    const user = await UserService.createUser(email, password);
    
    // Generate token
    const token = UserService.generateToken(user);
    res.cookie(COOKIE_NAME, token, cookieOptions);

    res.status(201).json({
      ok: true,
      message: 'User registered successfully',
      user: {
        id: user.id,
        email: user.email,
        created_at: user.created_at
      },
      token
    });

  } catch (error) {
    if (error.message === 'User already exists with this email') {
      return res.status(409).json({ error: error.message });
    }
    
    res.status(500).json({ error: 'Server error during registration' });
  }
});

//user login validation and authentication 
router.post('/login', validateLogin, async (req, res) => {
  try {
    // Check for validation errors
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(422).json({ 
        error: 'Validation failed', 
        details: errors.array() 
      });
    }

    const { email, password } = req.body;

    // Authenticate user
    const user = await UserService.authenticateUser(email, password);
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Generate token
    const token = UserService.generateToken(user);
    res.cookie(COOKIE_NAME, token, cookieOptions);

    res.json({
      ok: true,
      message: 'Login successful',
      user: {
        id: user.id,
        email: user.email,
        last_login_at: user.last_login_at
      },
      token
    });

  } catch (error) {
    res.status(500).json({ error: 'Server error during login' });
  }
});

// Google Sign-In with ID token
router.post('/google', async (req, res) => {
  try {
    const { idToken } = req.body;
    if (!idToken) {
      return res.status(400).json({ error: 'idToken is required' });
    }

    if (!GOOGLE_CLIENT_ID) {
      return res.status(500).json({ error: 'Google client not configured' });
    }

    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: GOOGLE_CLIENT_ID
    });
    const payload = ticket.getPayload();
    const email = payload && payload.email ? payload.email.toLowerCase() : null;
    const emailVerified = payload && payload.email_verified;

    if (!email || !emailVerified) {
      return res.status(401).json({ error: 'Email not verified with Google' });
    }

    // Find or create user without password
    let user = await UserService.findUserByEmail(email);
    if (!user) {
      // Create a new user record without a password
      // Reuse createUser path with a random password, or implement upsert
      // We'll insert minimal user directly if not found
      user = await new Promise((resolve, reject) => {
        const { pool } = require('./pool');
        pool.query(
          'INSERT INTO users (email, email_verified) VALUES (?, ?)',
          [email, true],
          (error, results) => {
            if (error) return reject(error);
            resolve({ id: results.insertId, email, created_at: new Date() });
          }
        );
      });
    }

    await UserService.updateLastLogin(user.id);
    const token = UserService.generateToken({ id: user.id, email: email });
    res.cookie(COOKIE_NAME, token, cookieOptions);

    return res.json({
      ok: true,
      message: 'Google sign-in successful',
      user: { id: user.id, email },
      token
    });
  } catch (error) {
    return res.status(401).json({ error: 'Invalid Google token' });
  }
});

// Get current user profile (requires authentication)
router.get('/me', authenticateToken, async (req, res) => {
  try {
    res.json({
      ok: true,
      user: {
        id: req.user.id,
        email: req.user.email,
        created_at: req.user.created_at,
        updated_at: req.user.updated_at,
        last_login_at: req.user.last_login_at
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Refresh token (requires authentication)
router.post('/refresh', authenticateToken, async (req, res) => {
  try {
    const token = UserService.generateToken(req.user);
    
    res.json({
      ok: true,
      message: 'Token refreshed successfully',
      token
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Logout (client-side token removal, server-side could implement token blacklisting)
router.post('/logout', authenticateToken, async (req, res) => {
  try {
    res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: 0 });
    res.json({
      ok: true,
      message: 'Logged out successfully'
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

module.exports = router;
