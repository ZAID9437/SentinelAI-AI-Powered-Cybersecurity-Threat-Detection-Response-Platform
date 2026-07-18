const axios = require("c:/Users/Zaid mansuri/OneDrive/Desktop/SentinelAI – AI-Powered Cybersecurity Threat Detection & Response Platform/backend/node_modules/axios");

(async () => {
  const base = "http://localhost:8000";
  console.log("1. Attempting login as superadmin...");
  
  try {
    const res = await axios.post(base + "/api/auth/login", {
      username: "superadmin",
      password: "SuperAdmin@123"
    });
    
    let token = res.data.access_token;
    if (!token) {
      console.error("Token not found.");
      process.exit(1);
    }
    console.log("SUCCESS: Initial Login.");

    const headers = { Authorization: `Bearer ${token}` };

    console.log("\n2. Testing Enable MFA...");
    const mfaEnableRes = await axios.post(base + "/api/profile/mfa/enable", {}, { headers });
    console.log("MFA ENABLE STATUS:", mfaEnableRes.status);
    console.log("Backup codes count:", mfaEnableRes.data.codes.length);

    console.log("\n3. Testing Disable MFA...");
    const mfaDisableRes = await axios.post(base + "/api/profile/mfa/disable", {}, { headers });
    console.log("MFA DISABLE STATUS:", mfaDisableRes.status);

    console.log("\n4. Testing Send Email Verification...");
    const emailSendRes = await axios.post(base + "/api/profile/email/verify-send", {}, { headers });
    console.log("EMAIL SEND STATUS:", emailSendRes.status);

    console.log("\n5. Testing Confirm Email Verification...");
    const emailConfirmRes = await axios.post(base + "/api/profile/email/verify-confirm", {}, { headers });
    console.log("EMAIL CONFIRM STATUS:", emailConfirmRes.status);

    console.log("\n6. Testing Send Phone Verification...");
    const phoneSendRes = await axios.post(base + "/api/profile/phone/verify-send", {}, { headers });
    console.log("PHONE SEND STATUS:", phoneSendRes.status);

    console.log("\n7. Testing Confirm Phone Verification...");
    const phoneConfirmRes = await axios.post(base + "/api/profile/phone/verify-confirm", {}, { headers });
    console.log("PHONE CONFIRM STATUS:", phoneConfirmRes.status);

    console.log("\n8. Testing Revoke All Sessions...");
    const revokeSessionsRes = await axios.post(base + "/api/profile/sessions/revoke-all", {}, { headers });
    console.log("REVOKE SESSIONS STATUS:", revokeSessionsRes.status);

    console.log("\n9. Testing Password Change Flow...");
    const pwChangeRes = await axios.post(base + "/api/profile/change-password", {
      currentPassword: "SuperAdmin@123",
      newPassword: "SuperAdminNew@456"
    }, { headers });
    console.log("PASSWORD CHANGE STATUS:", pwChangeRes.status);

    console.log("\n10. Testing Login with New Password...");
    const newLoginRes = await axios.post(base + "/api/auth/login", {
      username: "superadmin",
      password: "SuperAdminNew@456"
    });
    const newToken = newLoginRes.data.access_token;
    console.log("SUCCESS: Logged in with new credentials.");

    console.log("\n11. Reverting Password to Default...");
    const revertHeaders = { Authorization: `Bearer ${newToken}` };
    const pwRevertRes = await axios.post(base + "/api/profile/change-password", {
      currentPassword: "SuperAdminNew@456",
      newPassword: "SuperAdmin@123"
    }, { headers: revertHeaders });
    console.log("PASSWORD REVERT STATUS:", pwRevertRes.status);

    console.log("\nALL TESTS COMPLETED SUCCESSFULLY! Profile endpoints are fully operational.");
    process.exit(0);
  } catch (err) {
    if (err.response) {
      console.error("Error response:", err.response.status, err.response.data);
    } else {
      console.error("Error:", err.message);
    }
    process.exit(1);
  }
})();
