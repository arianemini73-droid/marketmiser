
const mysql = require("mysql2/promise");

const db = mysql.createPool({
    host: process.env.DB_HOST || "localhost",
    user: process.env.DB_USER || "u401308408_market",
    password: process.env.DB_PASSWORD || "MiSeRmArKeT1",
    database: process.env.DB_NAME || "u401308408_misermarket",
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

module.exports = db;
