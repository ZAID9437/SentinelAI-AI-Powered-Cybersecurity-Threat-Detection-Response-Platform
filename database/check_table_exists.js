const mysql = require("../backend/node_modules/mysql2/promise");

async function check() {
  const dbUrl = "mysql://root:@localhost:3306/sentinel_ai";
  const connection = await mysql.createConnection(dbUrl);
  
  const tablesToCheck = [
    "email_scans",
    "email_attachments",
    "email_urls",
    "scan_history",
    "users",
    "notifications",
    "activity_logs",
    "ai_predictions"
  ];
  
  for (const table of tablesToCheck) {
    try {
      const [rows] = await connection.query(`SHOW TABLES LIKE '${table}'`);
      if (rows.length > 0) {
        console.log(`✅ Table '${table}' exists.`);
        const [fields] = await connection.query(`DESCRIBE \`${table}\``);
        console.log("Columns:", fields.map(f => `${f.Field} (${f.Type})`).join(", "));
      } else {
        console.log(`❌ Table '${table}' does NOT exist.`);
      }
    } catch (err) {
      console.error(`Error checking '${table}':`, err.message);
    }
  }
  
  await connection.end();
}

check();
