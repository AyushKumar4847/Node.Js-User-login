// Import required packages
import express from 'express';
import mongoose from 'mongoose';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

// Create Express app
const app = express();
app.set('view engine', 'ejs'); // Set EJS as template engine

// Connect to MongoDB database
mongoose.connect('mongodb://127.0.0.1:27017/', {
    dbName: 'backend'
}).then(() => {
    console.log('Connected to MongoDB');
}).catch((err) => {
    console.log(err);
});

// Define user schema for MongoDB
const userSchema = new mongoose.Schema({
    username: String,
    email: String,
    password: String
});

// Create User model from schema
const User = mongoose.model('User', userSchema);

// ===== MIDDLEWARE SETUP =====

// Parse form data (for POST requests)
app.use(express.urlencoded({ extended: true }));

// Parse JSON data
app.use(express.json());

// Parse cookies from requests
app.use(cookieParser());

// Serve static files (CSS, images, etc.)
app.use(express.static('public'));

// Authentication middleware - check if user is logged in
const isAuthenticated = (req, res, next) => {
    const token = req.cookies.token; // Get token from cookies
    try {
        const decoded = jwt.verify(token, 'wueiyuerfged');
        req.user = decoded;
        console.log(decoded);
        next();
    } catch (err) {
        res.clearCookie('token');
        return res.redirect('/login');
    }

}
// Login page - show login form
app.get('/login', (req, res) => {
    res.render('login');
});

app.get('/register', (req, res) => {

    res.render('register');
});

// Logout page - show logout confirmation (requires authentication)
app.get('/logout', isAuthenticated, (req, res) => {
    res.render('logout', { name: req.user.username });
});

// Handle register form submission
app.post('/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        // Check if user already exists
        let existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).send('User already exists. Please login.');
        }
        const hashedPassword= await bcrypt.hash(password,10)
        // Create new user
        const newUser = await User.create({ username, email, password:hashedPassword });
        await newUser.save();

        // After registration → redirect to login
        res.redirect('/login');
    } catch (error) {
        console.error('Error during registration:', error);
        res.status(500).send('Error during registration');
    }
});


// Handle login form submission
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        let user = await User.findOne({ email });

        // If user not found → redirect to register
        if (!user) {
            return res.redirect('/register');
        }
        const isMatch = await bcrypt.compare(password, user.password);
        // If password is wrong → error
        if (!isMatch) {
            return res.render('login', { email, message: 'Incorrect Password' });
        }

        // If valid user → issue JWT token
        const token = jwt.sign(
            //whats inside the token || which user is making request
            { id: user._id, username: user.username }, // 1st parameter
            'wueiyuerfged',                            // 2nd parameter
            { expiresIn: '1m' }                        // 3rd parameter (optional)
        );
        res.cookie('token', token, {
            httpOnly: true,
            expires: new Date(Date.now() + 60 * 1000),
        });

        // ✅ Redirect to logout (or dashboard) only if login is successful
        res.redirect('/logout');
    } catch (error) {
        console.error('Error during login:', error);
        res.status(500).send('Error during login');
    }
});



// Handle logout action
app.post('/logout', (req, res) => {
    res.clearCookie('token'); // Remove the token
    res.redirect('/login'); // Go back to login
});



app.listen(3000, () => {
    console.log('Server is running on port 3000');
});