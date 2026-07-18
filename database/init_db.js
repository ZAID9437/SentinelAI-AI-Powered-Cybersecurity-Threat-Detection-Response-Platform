const mysql = require("../backend/node_modules/mysql2/promise");
const fs = require("fs");
const path = require("path");

async function init() {
  const dbUrl = "mysql://root:@localhost:3306";
  
  try {
    console.log("Connecting to MySQL server at localhost:3306...");
    const connection = await mysql.createConnection(dbUrl);
    console.log("Connected to MySQL server.");
    
    // Create DB
    await connection.query("CREATE DATABASE IF NOT EXISTS `sentinel_ai` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;");
    console.log("Database 'sentinel_ai' created or already exists.");
    
    // Use DB
    await connection.query("USE `sentinel_ai`;");
    
    // Read SQL file
    const sqlPath = path.join(__dirname, "sentinel_ai.sql");
    const sql = fs.readFileSync(sqlPath, "utf8");
    
    // Split statements by semicolon followed by newline
    const statements = sql
      .split(/;\r?\n/)
      .map(stmt => stmt.trim())
      .filter(stmt => stmt.length > 0);
      
    console.log(`Executing ${statements.length} SQL statements...`);
    for (let i = 0; i < statements.length; i++) {
      const stmt = statements[i];
      if (stmt.startsWith("--")) continue; // Skip pure comment blocks
      
      try {
        await connection.query(stmt);
      } catch (err) {
        // If it's a duplicate entry or table already exists, print a minor warning or ignore
        if (err.code === "ER_TABLE_EXISTS_ERROR" || err.code === "ER_DUP_ENTRY") {
          // Normal during re-runs
        } else {
          console.warn(`Warning on statement ${i+1}:`, stmt.substring(0, 80) + "...", "Error:", err.message);
        }
      }
    }
    
    console.log("Database schema imported successfully.");
    await connection.end();
  } catch (err) {
    console.error("Database initialization failed:", err);
    process.exit(1);
  }
}

init();
