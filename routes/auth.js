// routes/auth.js
const express = require('express');
const router = express.Router();
const { signup, signin, logout, getProfile } = require('../controllers/authController');
const { authenticate } = require('../middleware/auth');

router.post('/signup', signup);    // open to public
router.post('/signin', signin);    // open to public
router.post('/logout', authenticate, logout); // logout requires auth (optional)
router.get('/profile', authenticate, getProfile); // get profile of logged-in user

module.exports = router;
