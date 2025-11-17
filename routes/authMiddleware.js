const UserService = require('./userService');

const COOKIE_NAME = 'token';

// Middleware to verify JWT token
const authenticateToken = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];
    const bearerToken = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN
    const cookieToken = req.cookies && req.cookies[COOKIE_NAME];
    const token = bearerToken || cookieToken;

    if (!token) {
      return res.status(401).json({ error: 'Access token required' });
    }

    const decoded = UserService.verifyToken(token);
    
    // Get fresh user data from database
    const user = await UserService.findUserById(decoded.id);
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
};

// Middleware to optionally verify token (doesn't fail if no token)
const optionalAuth = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];
    const bearerToken = authHeader && authHeader.split(' ')[1];
    const cookieToken = req.cookies && req.cookies[COOKIE_NAME];
    const token = bearerToken || cookieToken;

    if (token) {
      const decoded = UserService.verifyToken(token);
      const user = await UserService.findUserById(decoded.id);
      if (user) {
        req.user = user;
      }
    }
    
    next();
  } catch (error) {
    // Continue without authentication for optional auth
    next();
  }
};

module.exports = {
  authenticateToken,
  optionalAuth
};
