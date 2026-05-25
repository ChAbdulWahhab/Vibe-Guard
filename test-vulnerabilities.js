// Test vulnerabilities for ShieldLens

const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

// 1. Missing Rate Limiting (express init without rate limiting)
const app = express();

// 2. Insecure CORS Configuration
app.use(cors({
    origin: '*'
}));

// 3. SQL Injection - Concatenation
app.get('/user/:id', (req, res) => {
    const id = req.params.id;
    db.query("SELECT * FROM users WHERE id = " + id);
});

// 4. SQL Injection - Template Literal Interpolation
app.get('/search', (req, res) => {
    const term = req.query.term;
    db.execute(`SELECT * FROM products WHERE name LIKE '%${term}%'`);
});

// 5. Weak Hashing - MD5 & SHA-1
function hashPassword(password) {
    const md5Hash = crypto.createHash('md5').update(password).digest('hex');
    const sha1Hash = crypto.createHash('sha1').update(password).digest('hex');
    return { md5Hash, sha1Hash };
}

// 6. Exposed Secret - Stripe Secret Key
const stripeKey = "sk_test_this_is_a_mock_key_12345";

// 7. XSS Vectors - innerHTML Assignment
function displayMessage(msg) {
    const element = document.getElementById('message');
    element.innerHTML = msg;
}

// 8. Insecure Storage - LocalStorage jwt write
function loginUser(jwtToken) {
    localStorage.setItem("jwt", jwtToken);
}

app.listen(3000, () => {
    console.log('Server running on port 3000');
});
