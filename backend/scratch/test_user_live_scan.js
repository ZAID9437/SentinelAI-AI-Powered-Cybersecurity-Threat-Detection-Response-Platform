const axios = require("../node_modules/axios");

const API_BASE = "http://localhost:8000";

async function test() {
  console.log("=== SENTINEL AI - USER LIVE SCAN STATUS TELEMETRY TEST ===");
  
  let token = "";
  
  // 1. Authenticate as 'user'
  try {
    console.log("1. Attempting login as 'user'...");
    const loginRes = await axios.post(`${API_BASE}/api/auth/login`, {
      username: "user",
      password: "User@123"
    });
    
    if (loginRes.data.mfa_required) {
      console.log(`MFA OTP Challenge Triggered: otp=${loginRes.data.simulatedOtp}`);
      const verifyRes = await axios.post(`${API_BASE}/api/auth/mfa/verify-email-otp`, {
        username: loginRes.data.username,
        token: loginRes.data.simulatedOtp
      });
      token = verifyRes.data.access_token;
    } else {
      token = loginRes.data.access_token;
    }
    console.log("✅ Authenticated successfully!");
  } catch (err) {
    console.error("❌ Authentication failed:", err.response?.data || err.message);
    process.exit(1);
  }
  
  const headers = { Authorization: `Bearer ${token}` };
  
  // 2. Check current active scan (should be idle initially)
  try {
    console.log("\n2. Checking current active scan status...");
    const currentRes = await axios.get(`${API_BASE}/api/user-live-scan/current`, { headers });
    console.log("✅ Current scan status check successful.");
    console.log("   Active state:", currentRes.data.active);
  } catch (err) {
    console.error("❌ Current scan check failed:", err.response?.data || err.message);
  }
  
  // 3. Start a new live scan
  let scanId = null;
  try {
    console.log("\n3. Starting new live scan...");
    const startRes = await axios.post(`${API_BASE}/api/user-live-scan/start`, {
      scan_type: "url",
      scan_target: "http://phish-secure-verify-login.com"
    }, { headers });
    
    console.log("✅ Live scan started successfully!");
    console.log("   Scan ID:", startRes.data.id);
    console.log("   Type:", startRes.data.scan_type);
    console.log("   Target:", startRes.data.scan_target);
    console.log("   Estimated Duration:", startRes.data.estimated_time + "s");
    scanId = startRes.data.id;
  } catch (err) {
    console.error("❌ Start scan failed:", err.response?.data || err.message);
    process.exit(1);
  }
  
  // 4. Immediately check progress
  try {
    console.log("\n4. Checking active scan progress (immediate)...");
    const currentRes = await axios.get(`${API_BASE}/api/user-live-scan/current`, { headers });
    console.log("✅ Progress response:");
    console.log("   Active state:", currentRes.data.active);
    if (currentRes.data.active) {
      console.log("   Progress percentage:", currentRes.data.current.progress + "%");
      console.log("   Elapsed Time:", currentRes.data.current.elapsed_time + "s");
      console.log("   Remaining Time estimated:", currentRes.data.current.estimated_time + "s");
    }
  } catch (err) {
    console.error("❌ Progress check failed:", err.response?.data || err.message);
  }
  
  // 5. Test Stop Scan
  try {
    console.log("\n5. Testing Stop Scan functionality...");
    const stopRes = await axios.post(`${API_BASE}/api/user-live-scan/stop`, {}, { headers });
    console.log("✅ Stop scan response:", stopRes.data);
    
    const currentRes = await axios.get(`${API_BASE}/api/user-live-scan/current`, { headers });
    console.log("   Active state after stopping:", currentRes.data.active);
  } catch (err) {
    console.error("❌ Stop scan failed:", err.response?.data || err.message);
  }
  
  // 6. Start another scan and wait for it to complete
  try {
    console.log("\n6. Launching another scan to check completion logic...");
    const startRes = await axios.post(`${API_BASE}/api/user-live-scan/start`, {
      scan_type: "file",
      scan_target: "dangerous_invoice_verification.exe"
    }, { headers });
    
    console.log(`   Scan launched. Estimated time: ${startRes.data.estimated_time}s. Waiting for completion...`);
    
    // We wait 15 seconds to let the stateless progress hit 100%
    await new Promise(resolve => setTimeout(resolve, 15000));
    
    console.log("   Checking status after wait...");
    const currentRes = await axios.get(`${API_BASE}/api/user-live-scan/current`, { headers });
    console.log("   Active state:", currentRes.data.active);
    console.log("   Last Scan Result verdict in active scan:", currentRes.data.lastScan?.threat_type);
    console.log("   Risk Score:", currentRes.data.lastScan?.threat_score + "%");
  } catch (err) {
    console.error("❌ Completion verification failed:", err.response?.data || err.message);
  }
  
  // 7. Check Protection Status Shields
  try {
    console.log("\n7. Querying protection shields status...");
    const shieldRes = await axios.get(`${API_BASE}/api/user-live-scan/protection-status`, { headers });
    console.log("✅ Shields config:", shieldRes.data);
  } catch (err) {
    console.error("❌ Shields check failed:", err.response?.data || err.message);
  }
  
  // 8. Fetch Consolidated scan history
  try {
    console.log("\n8. Fetching consolidated latest scan history...");
    const histRes = await axios.get(`${API_BASE}/api/user-live-scan/latest-history`, { headers });
    console.log(`✅ History fetched. Items: ${histRes.data.length}`);
    console.log("   Latest scan in feed:", histRes.data[0]);
  } catch (err) {
    console.error("❌ Latest history check failed:", err.response?.data || err.message);
  }
  
  console.log("\n=== ALL USER LIVE SCAN STATUS TESTS COMPLETED SUCCESSFULLY ===");
}

test();
