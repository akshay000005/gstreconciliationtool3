// server.js
// This is the backend server for your login system.

// --- 1. Import necessary packages ---
const express = require('express');
const admin = require('firebase-admin');
const bcrypt = require('bcryptjs');
const cors = require('cors');

// --- 2. Initialize Express App ---
const app = express();
app.use(express.json()); // Middleware to parse JSON bodies
app.use(cors());         // Middleware to allow cross-origin requests (from your HTML file)

// --- 3. Initialize Firebase Admin ---
//
// --- VERY IMPORTANT ---
// The filename inside the quotes below MUST EXACTLY MATCH the name of the .json file
// you downloaded from Firebase. The best way to ensure this is to copy the filename
// from your file explorer and paste it here.
//
const serviceAccount = require('./gstreconciliation3-firebase-adminsdk-fbsvc-f6bbcf83bb.json');

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

const db = admin.firestore();
const usersCollection = db.collection('users');

// --- 4. Define API Endpoints (Routes) ---

/**
 * @route   POST /signup
 * @desc    Register a new user
 * @access  Public
 */
app.post('/signup', async (req, res) => {
    try {
        const { username, password } = req.body;

        // Basic validation
        if (!username || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }

        // Check if user already exists
        const userSnapshot = await usersCollection.where('username', '==', username).get();
        if (!userSnapshot.empty) {
            return res.status(400).json({ message: 'Username already exists.' });
        }

        // Hash the password for security
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        // Create new user object
        const newUser = {
            username,
            password: hashedPassword,
            isApproved: false, // New users are not approved by default
            createdAt: new Date()
        };

        // Add the new user to the Firestore database
        const userRef = await usersCollection.add(newUser);

        console.log(`New user "${username}" signed up. Waiting for approval.`);
        res.status(201).json({ message: 'Signup successful! Please wait for admin approval.', userId: userRef.id });

    } catch (error) {
        console.error('Error in /signup:', error);
        res.status(500).json({ message: 'Server error during signup.' });
    }
});


/**
 * @route   POST /login
 * @desc    Authenticate a user
 * @access  Public
 */
app.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({ message: 'Username and password are required.' });
        }

        // Find the user by username
        const userSnapshot = await usersCollection.where('username', '==', username).get();
        if (userSnapshot.empty) {
            return res.status(400).json({ message: 'Invalid credentials.' });
        }

        // Get user data
        const userData = userSnapshot.docs[0].data();
        
        // Check if the password is correct
        const isMatch = await bcrypt.compare(password, userData.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid credentials.' });
        }

        // **** CHECK FOR APPROVAL ****
        if (!userData.isApproved) {
            return res.status(403).json({ message: 'Your account has not been approved by an administrator yet.' });
        }

        console.log(`User "${username}" logged in successfully.`);
        res.status(200).json({ message: 'Login successful!' });

    } catch (error) {
        console.error('Error in /login:', error);
        res.status(500).json({ message: 'Server error during login.' });
    }
});


/**
 * @route   GET /users
 * @desc    Get all users for the admin panel
 * @access  Admin
 */
app.get('/users', async (req, res) => {
    try {
        const snapshot = await usersCollection.orderBy('createdAt', 'desc').get();
        const users = [];
        snapshot.forEach(doc => {
            const { password, ...userData } = doc.data(); // Exclude password from response
            users.push({ id: doc.id, ...userData });
        });
        res.status(200).json(users);
    } catch (error) {
        console.error('Error in /users:', error);
        res.status(500).json({ message: 'Failed to fetch users.' });
    }
});


/**
 * @route   POST /approve
 * @desc    Approve a user
 * @access  Admin
 */
app.post('/approve', async (req, res) => {
    try {
        const { userId } = req.body;
        if (!userId) {
            return res.status(400).json({ message: 'User ID is required.' });
        }

        const userRef = usersCollection.doc(userId);
        await userRef.update({ isApproved: true });
        
        console.log(`User with ID "${userId}" has been approved.`);
        res.status(200).json({ message: 'User approved successfully.' });

    } catch (error) {
        console.error('Error in /approve:', error);
        res.status(500).json({ message: 'Failed to approve user.' });
    }
});


// --- 5. Start the Server ---
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
    console.log('Waiting for requests...');
});
