package com.crushftp.vulnerable;

import com.google.gson.Gson;
import org.apache.commons.fileupload.FileItem;
import org.apache.commons.fileupload.disk.DiskFileItemFactory;
import org.apache.commons.fileupload.servlet.ServletFileUpload;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;
import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.*;
import java.util.logging.Logger;

@WebServlet(name = "FunctionServlet", urlPatterns = { "/WebInterface/function/" })
public class FunctionServlet extends HttpServlet {
    private static final Logger logger = Logger.getLogger(FunctionServlet.class.getName());
    private final Gson gson = new Gson();

    private static final String UPLOAD_DIR = "/opt/tomcat/webapps/crushftp/WebInterface/uploads";

    @Override
    public void init() throws ServletException {
        super.init();
        File uploadDir = new File(UPLOAD_DIR);
        if (!uploadDir.exists()) {
            uploadDir.mkdirs();
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        doGet(request, response);
    }

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        response.setContentType("application/json");
        PrintWriter out = response.getWriter();

        // Check authentication using loginCheckHeaderAuth flow
        boolean authenticated = loginCheckHeaderAuth(request);

        if (!authenticated) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "Not authenticated");
            result.put("message", "Valid authentication required");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }

        // Get the authenticated session
        String crushAuthCookie = getCrushAuthCookie(request);
        SessionManager.UserSession session = SessionManager.getSession(crushAuthCookie);

        if (session == null) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "Session not found");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }

        String command = request.getParameter("command");
        if (command == null || command.isEmpty()) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "No command specified");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            out.print(gson.toJson(result));
            return;
        }

        logger.info("Executing command: " + command + " for user: " + session.getUsername());
        handleCommand(command, request, response, session, out);
    }

    /**
     * VULNERABLE METHOD: loginCheckHeaderAuth()
     * This mimics ServerSessionHTTP.java's loginCheckHeaderAuth() from CrushFTP
     * 
     * Based on ProjectDiscovery article showing the vulnerable code flow
     */
    private boolean loginCheckHeaderAuth(HttpServletRequest request) {
        // Validate CrushAuth cookie and c2f parameter
        String crushAuthCookie = getCrushAuthCookie(request);
        String c2fParam = request.getParameter("c2f");

        if (crushAuthCookie == null || c2fParam == null) {
            logger.warning("Missing CrushAuth cookie or c2f parameter");
            return false;
        }

        // Validate cookie format and c2f match
        if (!validateCookieFormat(crushAuthCookie, c2fParam)) {
            logger.warning("Invalid cookie format or c2f mismatch");
            return false;
        }

        // Check for AWS4-HMAC authorization header
        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && authHeader.trim().startsWith("AWS4-HMAC")) {
            logger.warning("[WARN] AWS4-HMAC authentication detected - entering vulnerable code path");

            // Extract username from credential field (mimicking the article's code lines
            // 5-7)
            String s3_username = authHeader.trim();
            String s3_username2 = s3_username.substring(s3_username.indexOf("=") + 1);
            String s3_username3 = s3_username2.substring(0, s3_username2.indexOf("/"));

            logger.warning("[WARN] Extracted username: " + s3_username3);

            // Initialize variables (mimicking the article's code lines 10-12)
            String user_pass = null;
            String user_name = s3_username3;
            boolean lookup_user_pass = true; // DEFAULT TO TRUE - THE VULNERABILITY!

            logger.warning("[WARN] Initial lookup_user_pass flag: " + lookup_user_pass);

            // Check if username contains tilde (mimicking the article's code lines 15-19)
            if (s3_username3.indexOf("~") >= 0) {
                user_pass = user_name.substring(user_name.indexOf("~") + 1);
                user_name = user_name.substring(0, user_name.indexOf("~"));
                lookup_user_pass = false;
                logger.info("Username contains tilde - lookup_user_pass set to false");
            }

            // CRITICAL: In vulnerable version 11.3.0, there's NO security check here
            // The patched version 11.3.1 adds this check:
            // if (!ServerStatus.BG("s3_auth_lookup_password_supported")) {
            // return false; // Block the vulnerable path
            // }
            if (!ServerConfig.getBooleanConfig("s3_auth_lookup_password_supported")) {
                logger.warning("🛡️  SECURITY PATCH ACTIVE: Blocking vulnerable authentication path");
                logger.warning("🛡️  s3_auth_lookup_password_supported is set to FALSE");
                logger.warning("🛡️  AWS4-HMAC authentication without tilde (~) is not allowed");
                logger.warning("🛡️  This prevents CVE-2025-31161 exploitation");
                return false; // BLOCK THE VULNERABLE PATH!
            }
            // ===== END OF SECURITY PATCH =====

            logger.warning(
                    "⚠️  s3_auth_lookup_password_supported is TRUE - allowing vulnerable path (not recommended)");
            logger.warning("[WARN] No security check present - proceeding to login_user_pass()");

            // Call login_user_pass with lookup_user_pass as anyPass parameter (line 24)
            // THIS IS THE VULNERABILITY: lookup_user_pass is passed as anyPass
            boolean loginSuccess = login_user_pass(lookup_user_pass, false, user_name,
                    lookup_user_pass ? "" : user_pass,
                    crushAuthCookie, request.getRemoteAddr());

            return loginSuccess;
        }

        return false;
    }

    /**
     * VULNERABLE METHOD: login_user_pass()
     * This mimics SessionCrush.java's login_user_pass() method
     * First parameter 'anyPass' is the overloaded lookup_user_pass flag
     */
    private boolean login_user_pass(boolean anyPass, boolean doAfterLogin,
            String user_name, String user_pass,
            String sessionId, String user_ip) {

        logger.warning("[WARN] Entered login_user_pass() method");
        logger.warning("[WARN] anyPass parameter: " + anyPass + " (this came from lookup_user_pass)");
        logger.warning("[WARN] user_name: " + user_name);
        logger.warning("[WARN] user_pass: " + (user_pass.isEmpty() ? "<EMPTY>" : user_pass));

        // Basic validation (from the article's code showing login_user_pass)
        if (user_name.length() <= 2000) {
            int length = user_pass.length();
            if (length <= 1000) { // max_password_length check
                logger.info("Attempting to verify user: " + user_name);

                // Call verify_user with anyPass parameter
                boolean verified = verify_user(user_name, user_pass, anyPass, doAfterLogin,
                        sessionId, user_ip);

                if (verified) {
                    logger.warning("[WARN] login_user_pass() returned TRUE - authentication successful");
                    return true;
                }
            }
        }

        logger.warning("[WARN] login_user_pass() returned FALSE - authentication failed");
        return false;
    }

    /**
     * VULNERABLE METHOD: verify_user()
     * This mimics SessionCrush.java's verify_user() which calls
     * UserTools.ut.verify_user()
     * The anyPass parameter determines if password verification is skipped
     */
    private boolean verify_user(String theUser, String thePass, boolean anyPass,
            boolean doAfterLogin, String sessionId, String user_ip) {

        logger.warning("[WARN] Entered verify_user() method");
        logger.warning("[WARN] anyPass parameter: " + anyPass);

        // This calls the UserTools.ut.verify_user equivalent
        UserDatabase.User user = UserTools.verify_user(theUser, thePass, anyPass);

        // From the article: "if (!anyPass && this.user == null &&
        // !theUser2.toLowerCase().equals("anonymous"))"
        if (!anyPass && user == null && !theUser.toLowerCase().equals("anonymous")) {
            logger.warning("Password incorrect (anyPass is false and user is null)");
            return false;
        }

        if (user != null) {
            logger.warning("[WARN] User verification successful");

            // Create/update session
            if (SessionManager.getSession(sessionId) != null) {
                SessionManager.UserSession session = SessionManager.getSession(sessionId);
                session.setAuthenticated(true);
                session.setIpAddress(user_ip);
            } else {
                SessionManager.createSessionWithId(sessionId, user.getUsername(), "AWS4-HMAC");
                SessionManager.UserSession session = SessionManager.getSession(sessionId);
                session.setAuthenticated(true);
                session.setIpAddress(user_ip);
            }

            return true;
        }

        return false;
    }

    private String getCrushAuthCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if ("CrushAuth".equals(cookie.getName())) {
                    return cookie.getValue();
                }
            }
        }
        return null;
    }

    private boolean validateCookieFormat(String cookie, String c2fParam) {
        // Format: 13 digits + underscore + 26 alphanumeric + 4 digits
        // Last 4 digits must match c2f parameter
        if (cookie.length() != 44)
            return false;

        String[] parts = cookie.split("_");
        if (parts.length != 2)
            return false;

        if (parts[0].length() != 13)
            return false;
        if (parts[1].length() != 30)
            return false;

        String cookieC2f = parts[1].substring(26);
        return cookieC2f.equals(c2fParam);
    }

    private void handleCommand(String command, HttpServletRequest request, HttpServletResponse response,
            SessionManager.UserSession session, PrintWriter out) {

        UserDatabase.User user = UserDatabase.getUser(session.getUsername());
        if (user == null) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "User not found");
            response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
            out.print(gson.toJson(result));
            return;
        }

        switch (command) {
            case "getUserList":
                handleGetUserList(user, out, response);
                break;
            case "getDir":
                handleGetDir(request, user, out);
                break;
            case "uploadFile":
                handleFileUpload(request, response, user, out);
                break;
            case "addUser":
                handleAddUser(request, user, out, response);
                break;
            case "whoami":
                handleWhoami(session, out);
                break;
            default:
                Map<String, Object> result = new HashMap<>();
                result.put("error", "Unknown command: " + command);
                response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
                out.print(gson.toJson(result));
        }
    }

    private void handleWhoami(SessionManager.UserSession session, PrintWriter out) {
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("user", session.getUsername());
        out.print(gson.toJson(result));
    }

    private void handleGetDir(HttpServletRequest request, UserDatabase.User user, PrintWriter out) {
        if (!user.hasPermission("read")) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Permission denied");
            out.print(gson.toJson(result));
            return;
        }

        String path = request.getParameter("path");
        if (path == null)
            path = user.getHomeDir();

        List<Map<String, Object>> files = new ArrayList<>();
        files.add(createFileEntry("document1.pdf", 245760, "file"));
        files.add(createFileEntry("confidential.txt", 1024, "file"));
        files.add(createFileEntry("uploads", 4096, "directory"));

        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("path", path);
        result.put("files", files);

        out.print(gson.toJson(result));
    }

    private Map<String, Object> createFileEntry(String name, long size, String type) {
        Map<String, Object> file = new HashMap<>();
        file.put("name", name);
        file.put("size", size);
        file.put("modified", System.currentTimeMillis());
        file.put("type", type);
        return file;
    }

    private void handleFileUpload(HttpServletRequest request, HttpServletResponse response,
            UserDatabase.User user, PrintWriter out) {
        if (!user.hasPermission("write")) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Permission denied");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }

        try {
            if (!ServletFileUpload.isMultipartContent(request)) {
                Map<String, Object> result = new HashMap<>();
                result.put("success", false);
                result.put("error", "Not a multipart request");
                out.print(gson.toJson(result));
                return;
            }

            DiskFileItemFactory factory = new DiskFileItemFactory();
            factory.setSizeThreshold(1024 * 1024);
            factory.setRepository(new File(System.getProperty("java.io.tmpdir")));

            ServletFileUpload upload = new ServletFileUpload(factory);
            upload.setFileSizeMax(100 * 1024 * 1024);

            List<FileItem> items = upload.parseRequest(request);
            String uploadedFileName = null;
            String uploadPath = UPLOAD_DIR;

            for (FileItem item : items) {
                if (!item.isFormField()) {
                    String fileName = new File(item.getName()).getName();
                    uploadedFileName = fileName;

                    String filePath = uploadPath + File.separator + fileName;
                    File storeFile = new File(filePath);
                    storeFile.getParentFile().mkdirs();
                    item.write(storeFile);

                    logger.warning("[WARN] FILE UPLOADED: " + fileName + " by " + user.getUsername());

                    if (fileName.endsWith(".jsp")) {
                        storeFile.setReadable(true, false);
                        storeFile.setExecutable(true, false);
                        logger.warning("[WARN] JSP WEBSHELL UPLOADED: " + fileName);
                    }
                }
            }

            if (uploadedFileName != null) {
                Map<String, Object> result = new HashMap<>();
                result.put("success", true);
                result.put("message", "File uploaded successfully");
                result.put("filename", uploadedFileName);
                result.put("path", "/WebInterface/uploads/" + uploadedFileName);
                result.put("url", "http://" + request.getServerName() + ":" +
                        request.getServerPort() + "/crushftp/WebInterface/uploads/" + uploadedFileName);
                out.print(gson.toJson(result));
            } else {
                Map<String, Object> result = new HashMap<>();
                result.put("success", false);
                result.put("error", "No file uploaded");
                out.print(gson.toJson(result));
            }

        } catch (Exception e) {
            logger.severe("File upload error: " + e.getMessage());
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Upload failed: " + e.getMessage());
            out.print(gson.toJson(result));
        }
    }

    private void handleGetUserList(UserDatabase.User user, PrintWriter out, HttpServletResponse response) {
        if (!user.hasPermission("admin")) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Admin permission required");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }

        List<String> usernames = UserDatabase.getAllUsernames();
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("users", usernames);
        out.print(gson.toJson(result));
    }

    private void handleAddUser(HttpServletRequest request, UserDatabase.User user,
            PrintWriter out, HttpServletResponse response) {
        if (!user.hasPermission("admin")) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Admin permission required");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }

        String newUsername = request.getParameter("username");
        String newPassword = request.getParameter("password");

        if (newUsername == null || newPassword == null) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Username and password required");
            out.print(gson.toJson(result));
            return;
        }

        UserDatabase.addUser(newUsername, newPassword, new String[] { "read", "write" });
        logger.info("New user created: " + newUsername + " by admin: " + user.getUsername());

        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("message", "User " + newUsername + " created successfully");
        out.print(gson.toJson(result));
    }
}