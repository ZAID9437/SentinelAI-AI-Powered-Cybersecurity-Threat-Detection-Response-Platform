const mysql = require("../backend/node_modules/mysql2/promise");

async function check() {
  const dbUrl = "mysql://root:@localhost:3306/sentinel_ai";
  const connection = await mysql.createConnection(dbUrl);
  
  try {
    const [tables] = await connection.query("SHOW TABLES");
    console.log("All tables in DB:", tables.map(t => Object.values(t)[0]));
    
    // Check security_scores table columns
    try {
      const [cols] = await connection.query("DESCRIBE security_scores");
      console.log("Columns in security_scores:", cols.map(c => `${c.Field} (${c.Type})`));
    } catch (e) {
      console.log("❌ Table 'security_scores' does not exist.");
    }

    // Check threat_logs table columns
    try {
      const [cols] = await connection.query("DESCRIBE threat_logs");
      console.log("Columns in threat_logs:", cols.map(c => `${c.Field} (${c.Type})`));
    } catch (e) {
      console.log("❌ Table 'threat_logs' does not exist.");
    }
    
  } catch (err) {
    console.error("Database connection failed:", err.message);
  }
  
  await connection.end();
}

check();
