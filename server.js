const express = require('express');
const cors = require('cors');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

const USERS_FILE = 'users.json';
const TODOS_FILE = 'todos.json';

if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([]));
}
if (!fs.existsSync(TODOS_FILE)) {
    fs.writeFileSync(TODOS_FILE, JSON.stringify({}));
}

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

// Serve index.html for root route
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.post('/register', async (req, res) => {
    const { name, email, password, confirmPassword } = req.body;
    
    if (!name || !email || !password || !confirmPassword) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    
    if (password !== confirmPassword) {
        return res.status(400).json({ error: 'Passwords do not match' });
    }
    
    if (password.length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }
    
    const users = readUsers();
    const existingUser = users.find(u => u.email === email);
    
    if (existingUser) {
        return res.status(400).json({ error: 'Email already registered' });
    }
    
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
    
    const token = jwt.sign({ email: email, name: name }, 'secret_key', { expiresIn: '7d' });
    
    res.json({ success: true, token: token, user: { name: name, email: email } });
});

app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    
    if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
    }
    
    const users = readUsers();
    const user = users.find(u => u.email === email);
    
    if (!user) {
        return res.status(401).json({ error: 'Account not found. Please register first.' });
    }
    
    const isValidPassword = await bcrypt.compare(password, user.password);
    
    if (!isValidPassword) {
        return res.status(401).json({ error: 'Incorrect password' });
    }
    
    user.lastLogin = new Date().toISOString();
    user.loginCount = (user.loginCount || 0) + 1;
    writeUsers(users);
    
    const token = jwt.sign({ email: email, name: user.name }, 'secret_key', { expiresIn: '7d' });
    
    res.json({ success: true, token: token, user: { name: user.name, email: user.email } });
});

function verifyToken(req, res, next) {
    const token = req.headers['authorization'];
    if (!token) {
        return res.status(401).json({ error: 'No token provided' });
    }
    jwt.verify(token, 'secret_key', (err, decoded) => {
        if (err) {
            return res.status(401).json({ error: 'Invalid token' });
        }
        req.user = decoded;
        next();
    });
}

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
        completed: todo.completed
    }));
    
    res.json(todosWithId);
});

app.post('/todos', verifyToken, (req, res) => {
    const { date, task } = req.body;
    const email = req.user.email;
    
    if (!date || !task) {
        return res.status(400).json({ error: 'Date and task are required' });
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
    res.json({ message: 'Task added!' });
});

app.patch('/todos/:id/toggle', verifyToken, (req, res) => {
    const { id } = req.params;
    const [date, index] = id.split('_');
    const todos = readTodos();
    const email = req.user.email;
    
    if (todos[email] && todos[email][date] && todos[email][date][parseInt(index)]) {
        todos[email][date][parseInt(index)].completed = !todos[email][date][parseInt(index)].completed;
        writeTodos(todos);
        return res.json({ message: 'Toggled!' });
    }
    
    res.status(404).json({ error: 'Not found' });
});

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
        return res.json({ message: 'Deleted!' });
    }
    
    res.status(404).json({ error: 'Not found' });
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`✅ Server running on http://localhost:${PORT}`);
});