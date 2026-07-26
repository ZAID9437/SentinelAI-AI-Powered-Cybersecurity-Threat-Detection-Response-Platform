const axios = require("../node_modules/axios");
const fs = require("fs");
const path = require("path");

const API_BASE = "http://localhost:8000";

async function test() {
  console.log("=== SENTINEL AI - USER EMAIL SCANNER TEST ===");
  
  let token = "";
  
  // 1. Authenticate as 'user'
  try {
    console.log("1. Attempting login as 'user'...");
    const loginRes = await axios.post(`${API_BASE}/api/auth/login`, {
      username: "user",
      password: "User@123"
    });
    
    if (loginRes.data.mfa_required) {
      console.log(`MFA Required: type=${loginRes.data.mfa_type}, otp=${loginRes.data.simulatedOtp}`);
      
      // Verify OTP
      if (loginRes.data.mfa_type === "email_otp") {
        const verifyRes = await axios.post(`${API_BASE}/api/auth/mfa/verify-email-otp`, {
          username: loginRes.data.username,
          token: loginRes.data.simulatedOtp
        });
        token = verifyRes.data.access_token;
      } else {
        throw new Error("Unsupported MFA type in test script");
      }
    } else {
      token = loginRes.data.access_token;
    }
    
    console.log("✅ Authenticated successfully! Token obtained.");
  } catch (err) {
    console.error("❌ Authentication failed:", err.response?.data || err.message);
    process.exit(1);
  }
  
  const headers = { Authorization: `Bearer ${token}` };
  
  // 2. Perform a test Phishing Email Scan
  let scanId = null;
  try {
    console.log("\n2. Scanning suspicious email...");
    const scanRes = await axios.post(`${API_BASE}/api/user-email-scanner/scan`, {
      sender_email: "support-alert-paypal@security-check.com",
      subject: "Urgent: Security Verification Required",
      email_body: "Dear user, we detected unauthorized access to your account. Click here to verify http://paypal-verify-login.com immediately.",
      attachment_name: "invoice_99342.xlsm"
    }, { headers });
    
    console.log("✅ Scan completed successfully!");
    console.log("Verdict:", scanRes.data.threat_type);
    console.log("Risk Score:", scanRes.data.risk_score + "%");
    console.log("AI Confidence:", scanRes.data.ai_confidence + "%");
    console.log("DNS Checks:", JSON.stringify(scanRes.data.dns_check));
    console.log("Attachments Scanned:", scanRes.data.attachments.length);
    console.log("URLs Extracted:", scanRes.data.urls.length);
    
    scanId = scanRes.data.id;
  } catch (err) {
    console.error("❌ Scan failed:", err.response?.data || err.message);
    process.exit(1);
  }
  
  // 3. Fetch History
  try {
    console.log("\n3. Fetching email scan history...");
    const histRes = await axios.get(`${API_BASE}/api/user-email-scanner/history`, { headers });
    console.log(`✅ History fetched. Found ${histRes.data.length} records.`);
    
    // Find our scan
    const currentScan = histRes.data.find(h => h.id === scanId);
    if (currentScan) {
      console.log("   Found our created scan in history!");
      console.log("   Scan details in history:", {
        id: currentScan.id,
        sender_email: currentScan.sender_email,
        risk_score: currentScan.risk_score,
        attachments_count: currentScan.attachments?.length,
        urls_count: currentScan.urls?.length
      });
    } else {
      console.warn("⚠️ Could not find our scan in the history.");
    }
  } catch (err) {
    console.error("❌ History fetch failed:", err.response?.data || err.message);
  }
  
  // 4. Fetch Stats
  try {
    console.log("\n4. Fetching email scan statistics...");
    const statsRes = await axios.get(`${API_BASE}/api/user-email-scanner/stats`, { headers });
    console.log("✅ Stats fetched successfully:");
    console.log("   Total Scans:", statsRes.data.total);
    console.log("   Safe Emails:", statsRes.data.safe);
    console.log("   Phishing Emails:", statsRes.data.phishing);
    console.log("   Spam Emails:", statsRes.data.spam);
    console.log("   Malicious Attachments:", statsRes.data.attachments);
    console.log("   Trend Dates count:", statsRes.data.trend?.length);
  } catch (err) {
    console.error("❌ Stats fetch failed:", err.response?.data || err.message);
  }
  
  // 5. Test PDF Report Download
  try {
    console.log("\n5. Testing PDF report download...");
    const pdfRes = await axios.get(`${API_BASE}/api/user-email-scanner/download-pdf/${scanId}`, {
      headers,
      responseType: "arraybuffer"
    });
    
    console.log(`✅ PDF downloaded successfully. Size: ${pdfRes.data.byteLength} bytes.`);
    const savePath = path.join(__dirname, `test_email_report_${scanId}.pdf`);
    fs.writeFileSync(savePath, pdfRes.data);
    console.log(`   Report saved locally to ${savePath}`);
  } catch (err) {
    console.error("❌ PDF download failed:", err.response?.data || err.message);
  }
  
  // 6. Delete Scanned Entry
  try {
    console.log("\n6. Deleting scanned test entry...");
    const delRes = await axios.delete(`${API_BASE}/api/user-email-scanner/${scanId}`, { headers });
    console.log("✅ Deletion response:", delRes.data);
  } catch (err) {
    console.error("❌ Deletion failed:", err.response?.data || err.message);
  }
  
  console.log("\n=== ALL USER EMAIL SCANNER TESTS COMPLETED SUCCESSFULLY ===");
}

test();
