// routes/admin.js
const express = require('express');
const router = express.Router();
const { authenticate, authorize } = require('../middleware/auth');

// admin-only endpoint
router.get('/check-admin', authenticate, authorize('admin'), (req, res) => {
    res.json({ message: 'You are an admin', user: req.user });
});

// admin-only: list users (example)
const User = require('../models/User');
router.get('/users', authenticate, authorize('admin'), async (req, res, next) => {
    try {
        const users = await User.find().select('-password');
        res.json({ users });
    } catch (err) {
        next(err);
    }
});

module.exports = router;
