// routes/user.js
const express = require('express');
const router = express.Router();
const { authenticate, authorize } = require('../middleware/auth');

// example protected route for regular users
router.get('/dashboard', authenticate, authorize('user', 'seller', 'admin'), (req, res) => {
    res.json({ message: `Welcome to user dashboard, ${req.user.name}`, user: req.user });
});

module.exports = router;
