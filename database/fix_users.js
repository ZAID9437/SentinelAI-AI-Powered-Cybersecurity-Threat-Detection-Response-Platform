const mysql = require("../backend/node_modules/mysql2/promise");

async function fix() {
  const dbUrl = "mysql://root:@localhost:3306/sentinel_ai";
  const connection = await mysql.createConnection(dbUrl);
  
  try {
    // 1. Add user 'user' if not present
    const [existing] = await connection.query("SELECT id FROM users WHERE username = 'user'");
    if (existing.length === 0) {
      console.log("Re-inserting user 'user'...");
      const passwordHash = '$2b$12$BsSmv.s2ehrZEL52nr0Z1Oy0zZsW9FW5afEPxdNE0IvEivhYsfKzm'; // Hash of User@123
      await connection.query(
        "INSERT INTO users (id, username, email, password_hash, role_id, status) VALUES (3, 'user', 'user@sentinelai.com', ?, 3, 'active')",
        [passwordHash]
      );
      console.log("✅ User 'user' inserted successfully.");
    } else {
      console.log("User 'user' already exists.");
    }
    
    // 2. Set Zaid9437 password to User@123 too, to ensure it works
    const passwordHash = '$2b$12$BsSmv.s2ehrZEL52nr0Z1Oy0zZsW9FW5afEPxdNE0IvEivhYsfKzm';
    await connection.query("UPDATE users SET password_hash = ? WHERE username = 'Zaid9437'", [passwordHash]);
    console.log("✅ User 'Zaid9437' password reset to User@123.");
  } catch (err) {
    console.error("Database query failed:", err.message);
  }
  
  await connection.end();
}

fix();
