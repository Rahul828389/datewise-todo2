const express = require('express');
const cors = require('cors');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

// Secret key for JWT
const JWT_SECRET = 'your_super_secret_key_change_this_in_production';

// Data files
const USERS_FILE = 'users.json';
const TODOS_FILE = 'todos.json';

// Initialize files if they don't exist
if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([]));
}
if (!fs.existsSync(TODOS_FILE)) {
    fs.writeFileSync(TODOS_FILE, JSON.stringify({}));
}

// Helper functions
function readTodos() {
    const data = fs.readFileSync(TODOS_FILE);
    return JSON.parse(data);
}

function writeTodos(todos) {
    fs.writeFileSync(TODOS_FILE, JSON.stringify(todos, null, 2));
}

function readUsers() {
    const data = fs.readFileSync(USERS_FILE);
    return JSON.parse(data);
}

function writeUsers(users) {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

// ============ REGISTER API (Only this creates new users) ============
app.post('/register', async (req, res) => {
    const { name, email, password, confirmPassword } = req.body;
    
    // Validation
    if (!name || !email || !password || !confirmPassword) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    if (password !== confirmPassword) {
        return res.status(400).json({ error: 'Passwords do not match' });
    }
    
    if (password.length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }
    
    // Email format validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ error: 'Invalid email format' });
    }
    
    const users = readUsers();
    const existingUser = users.find(u => u.email === email);
    
    if (existingUser) {
        return res.status(400).json({ error: 'Email already registered. Please login instead.' });
    }
    
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);
    
    const newUser = {
        id: Date.now().toString(),
        name: name,
        email: email,
        password: hashedPassword,
        createdAt: new Date().toISOString(),
        lastLogin: null,
        loginCount: 0
    };
    
    users.push(newUser);
    writeUsers(users);
    
    // Create JWT token
    const token = jwt.sign(
        { email: email, name: name, userId: newUser.id }, 
        JWT_SECRET, 
        { expiresIn: '7d' }
    );
    
    res.json({ 
        success: true, 
        message: 'Account created successfully!',
        token: token,
        user: { name: name, email: email }
    });
});

// ============ LOGIN API (Only for existing users) ============
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    
    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
    }
    
    const users = readUsers();
    const user = users.find(u => u.email === email);
    
    // Check if user exists
    if (!user) {
        return res.status(401).json({ error: 'Account not found. Please register first.' });
    }
    
    // Verify password
    const isValidPassword = await bcrypt.compare(password, user.password);
    
    if (!isValidPassword) {
        return res.status(401).json({ error: 'Incorrect password. Please try again.' });
    }
    
    // Update login info
    user.lastLogin = new Date().toISOString();
    user.loginCount = (user.loginCount || 0) + 1;
    writeUsers(users);
    
    // Create JWT token
    const token = jwt.sign(
        { email: email, name: user.name, userId: user.id }, 
        JWT_SECRET, 
        { expiresIn: '7d' }
    );
    
    res.json({ 
        success: true, 
        message: 'Login successful!',
        token: token,
        user: { name: user.name, email: user.email }
    });
});

// ============ VERIFY TOKEN MIDDLEWARE ============
function verifyToken(req, res, next) {
    const token = req.headers['authorization'];
    
    if (!token) {
        return res.status(401).json({ error: 'No token provided. Please login.' });
    }
    
    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(401).json({ error: 'Invalid or expired token. Please login again.' });
        }
        req.user = decoded;
        next();
    });
}

// ============ TODOS API (Protected) ============

// Get todos for specific user and date
app.get('/todos/:date', verifyToken, (req, res) => {
    const { date } = req.params;
    const email = req.user.email;
    const todos = readTodos();
    
    if (!todos[email]) {
        return res.json([]);
    }
    
    const userTodos = todos[email][date] || [];
    const todosWithId = userTodos.map((todo, index) => ({
        id: `${date}_${index}`,
        task: todo.task,
        completed: todo.completed,
        createdAt: todo.createdAt
    }));
    
    res.json(todosWithId);
});

// Add new todo
app.post('/todos', verifyToken, (req, res) => {
    const { date, task } = req.body;
    const email = req.user.email;
    
    if (!date || !task) {
        return res.status(400).json({ error: 'Date and task are required' });
    }
    
    if (task.trim().length === 0) {
        return res.status(400).json({ error: 'Task cannot be empty' });
    }
    
    const todos = readTodos();
    
    if (!todos[email]) {
        todos[email] = {};
    }
    
    if (!todos[email][date]) {
        todos[email][date] = [];
    }
    
    todos[email][date].push({
        task: task.trim(),
        completed: false,
        createdAt: new Date().toISOString()
    });
    
    writeTodos(todos);
    res.json({ message: 'Task added successfully!' });
});

// Toggle todo completion
app.patch('/todos/:id/toggle', verifyToken, (req, res) => {
    const { id } = req.params;
    const [date, index] = id.split('_');
    const todos = readTodos();
    const email = req.user.email;
    
    if (todos[email] && todos[email][date] && todos[email][date][parseInt(index)]) {
        todos[email][date][parseInt(index)].completed = 
            !todos[email][date][parseInt(index)].completed;
        writeTodos(todos);
        return res.json({ message: 'Task toggled!' });
    }
    
    res.status(404).json({ error: 'Task not found' });
});

// Delete todo
app.delete('/todos/:id', verifyToken, (req, res) => {
    const { id } = req.params;
    const [date, index] = id.split('_');
    const todos = readTodos();
    const email = req.user.email;
    
    if (todos[email] && todos[email][date] && todos[email][date][parseInt(index)]) {
        todos[email][date].splice(parseInt(index), 1);
        if (todos[email][date].length === 0) {
            delete todos[email][date];
        }
        writeTodos(todos);
        return res.json({ message: 'Task deleted!' });
    }
    
    res.status(404).json({ error: 'Task not found' });
});

// Get user profile
app.get('/profile', verifyToken, (req, res) => {
    const users = readUsers();
    const user = users.find(u => u.email === req.user.email);
    
    if (user) {
        const { password, ...userData } = user;
        res.json(userData);
    } else {
        res.status(404).json({ error: 'User not found' });
    }
});

// Get all users (for debugging - remove in production)
app.get('/users', (req, res) => {
    const users = readUsers();
    const safeUsers = users.map(({ password, ...user }) => user);
    res.json(safeUsers);
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`✅ Server running on http://localhost:${PORT}`);
    console.log(`📁 Data saved in users.json and todos.json`);
    console.log(`🔐 Security: Users must register before login`);
});