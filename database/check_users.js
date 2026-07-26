const mysql = require("../backend/node_modules/mysql2/promise");

async function check() {
  const dbUrl = "mysql://root:@localhost:3306/sentinel_ai";
  const connection = await mysql.createConnection(dbUrl);
  
  try {
    const [users] = await connection.query("SELECT id, username, email, role_id FROM users");
    console.log("Users in database:", users);
  } catch (err) {
    console.error("Error querying users:", err.message);
  }
  
  await connection.end();
}

check();
