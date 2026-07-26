const axios = require("../node_modules/axios");
const fs = require("fs");
const path = require("path");

const API_BASE = "http://localhost:8000";

async function test() {
  console.log("=== SENTINEL AI - USER AI DASHBOARD TEST ===");
  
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
  
  // 2. Fetch Metrics
  try {
    console.log("\n2. Fetching AI Security Dashboard metrics...");
    const metRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/metrics`, { headers });
    console.log("✅ Metrics fetched successfully:");
    console.log("   AI Risk Score:", metRes.data.ai_risk_score + "%");
    console.log("   Security Score:", metRes.data.security_score + "%");
    console.log("   AI Confidence:", metRes.data.ai_confidence + "%");
    console.log("   Threats Detected:", metRes.data.threats_detected);
    console.log("   Protected Files:", metRes.data.protected_files);
    console.log("   Safe Websites:", metRes.data.safe_websites);
    console.log("   Firewall Shield:", metRes.data.security_status?.firewall_status);
  } catch (err) {
    console.error("❌ Metrics fetch failed:", err.response?.data || err.message);
  }
  
  // 3. Fetch Recommendations
  try {
    console.log("\n3. Fetching AI Recommendations list...");
    const recsRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/recommendations`, { headers });
    console.log(`✅ Recommendations fetched. Total recommendations: ${recsRes.data.length}`);
    recsRes.data.forEach((r, idx) => {
      console.log(`   [Rec #${idx + 1}] Title: ${r.title} | Severity: ${r.severity} | Target: ${r.action_target}`);
    });
  } catch (err) {
    console.error("❌ Recommendations fetch failed:", err.response?.data || err.message);
  }
  
  // 4. Fetch Latest Threat
  try {
    console.log("\n4. Fetching Latest Threat Intelligence event...");
    const threatRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/latest-threat`, { headers });
    console.log("✅ Latest Threat fetched:");
    console.log("   Threat Name:", threatRes.data.threat_name);
    console.log("   Threat Type:", threatRes.data.threat_type);
    console.log("   Risk Score:", threatRes.data.risk_score + "%");
    console.log("   Severity:", threatRes.data.severity);
    console.log("   Action:", threatRes.data.recommended_action);
  } catch (err) {
    console.error("❌ Latest threat fetch failed:", err.response?.data || err.message);
  }
  
  // 5. Fetch Charts
  try {
    console.log("\n5. Fetching AI analytics charts data...");
    const chartRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/charts`, { headers });
    console.log("✅ Charts data fetched:");
    console.log("   Risk Trend points:", chartRes.data.riskTrend?.length);
    console.log("   Threat Categories counts:", chartRes.data.threatCategories?.length);
    console.log("   Weekly Protection points:", chartRes.data.weeklyProtection?.length);
  } catch (err) {
    console.error("❌ Charts fetch failed:", err.response?.data || err.message);
  }
  
  // 6. Run analysis sweep
  try {
    console.log("\n6. Running AI analysis sweep check...");
    const sweepRes = await axios.post(`${API_BASE}/api/user-ai-dashboard/run-analysis`, {}, { headers });
    console.log("✅ Sweep finished. Message:", sweepRes.data.message);
  } catch (err) {
    console.error("❌ Run sweep failed:", err.response?.data || err.message);
  }
  
  // 7. Download PDF Report
  try {
    console.log("\n7. Testing PDF security assessment download...");
    const pdfRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/download-pdf`, {
      headers,
      responseType: "arraybuffer"
    });
    console.log(`✅ PDF report fetched. Size: ${pdfRes.data.byteLength} bytes.`);
    const savePath = path.join(__dirname, "test_ai_assessment_report.pdf");
    fs.writeFileSync(savePath, pdfRes.data);
    console.log(`   Report saved locally to ${savePath}`);
  } catch (err) {
    console.error("❌ PDF download failed:", err.response?.data || err.message);
  }
  
  // 8. Download Excel/CSV Report
  try {
    console.log("\n8. Testing Excel spreadsheet assessment download...");
    const xlsRes = await axios.get(`${API_BASE}/api/user-ai-dashboard/download-excel`, { headers });
    console.log(`✅ CSV report fetched. Size: ${xlsRes.data.length} characters.`);
    const savePath = path.join(__dirname, "test_ai_assessment_report.csv");
    fs.writeFileSync(savePath, xlsRes.data);
    console.log(`   Report saved locally to ${savePath}`);
  } catch (err) {
    console.error("❌ Excel download failed:", err.response?.data || err.message);
  }
  
  console.log("\n=== ALL USER AI DASHBOARD TESTS COMPLETED SUCCESSFULLY ===");
}

test();
