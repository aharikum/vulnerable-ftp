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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@WebServlet(name = "FunctionServlet", urlPatterns = {"/WebInterface/function/"})
public class FunctionServlet extends HttpServlet {
    private static final Logger logger = Logger.getLogger(FunctionServlet.class.getName());
    private final Gson gson = new Gson();
    
    private static final String UPLOAD_DIR = "/opt/tomcat/webapps/crushftp/WebInterface/uploads";
    
    @Override
    public void init() throws ServletException {
        super.init();
        // Create upload directory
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
        
        // Check authentication - THIS IS WHERE THE VULNERABILITY IS EXPLOITED
        SessionManager.UserSession session = checkAuthentication(request);
        
        if (session == null || !session.isAuthenticated()) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "Not authenticated");
            result.put("message", "Valid authentication required");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }
        
        // Get command
        String command = request.getParameter("command");
        
        if (command == null || command.isEmpty()) {
            Map<String, Object> result = new HashMap<>();
            result.put("error", "No command specified");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            out.print(gson.toJson(result));
            return;
        }
        
        logger.info("Executing command: " + command + " for user: " + session.getUsername());
        
        // Handle commands
        handleCommand(command, request, response, session, out);
    }
    
    /**
     * VULNERABLE AUTHENTICATION CHECK
     * Checks for both standard session and AWS4-HMAC authentication
     * The AWS4-HMAC path contains the race condition vulnerability
     */
    private SessionManager.UserSession checkAuthentication(HttpServletRequest request) {
        // Validate CrushAuth cookie format first
        String crushAuthCookie = null;
        String c2fParam = request.getParameter("c2f");
        
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if ("CrushAuth".equals(cookie.getName())) {
                    crushAuthCookie = cookie.getValue();
                    break;
                }
            }
        }
        
        // Validate cookie format: timestamp_randomstring+c2f
        // Example: 1743113839553_vD96EZ70ONL6xAd1DAJhXMZYMn1111
        if (crushAuthCookie != null && c2fParam != null) {
            Pattern cookiePattern = Pattern.compile("^\\d{13}_[a-zA-Z0-9]{26}(\\d{4})$");
            Matcher matcher = cookiePattern.matcher(crushAuthCookie);
            
            if (matcher.find()) {
                String cookieC2f = matcher.group(1);
                if (!cookieC2f.equals(c2fParam)) {
                    logger.warning("c2f parameter mismatch: cookie=" + cookieC2f + ", param=" + c2fParam);
                    return null;
                }
            } else {
                logger.warning("Invalid CrushAuth cookie format: " + crushAuthCookie);
                return null;
            }
        } else {
            logger.warning("Missing CrushAuth cookie or c2f parameter");
            return null;
        }
        
        // Check Authorization header for AWS4-HMAC
        String authHeader = request.getHeader("Authorization");
        
        if (authHeader != null && authHeader.startsWith("AWS4-HMAC")) {
            // Parse AWS4-HMAC header
            Map<String, String> aws4Data = parseAWS4Header(authHeader);
            
            if (aws4Data != null) {
                String username = aws4Data.get("username");
                
                logger.warning("⚠️  AWS4-HMAC authentication attempt for user: " + username);
                
                // Check if session exists for this cookie
                SessionManager.UserSession existingSession = SessionManager.getSession(crushAuthCookie);
                if (existingSession != null && existingSession.getUsername().equals(username)) {
                    return existingSession;
                }
                
                // VULNERABLE: Call loginuserpass with AWS4-HMAC
                String newSessionId = loginUserPassAWS4(username, crushAuthCookie, 
                                                        request.getRemoteAddr());
                
                if (newSessionId != null) {
                    return SessionManager.getSession(newSessionId);
                }
            }
        }
        
        return null;
    }
    
    /**
     * Parse AWS4-HMAC-SHA256 authorization header
     */
    private Map<String, String> parseAWS4Header(String authHeader) {
        try {
            Pattern credentialPattern = Pattern.compile("Credential=([^,\\s]+)");
            Matcher matcher = credentialPattern.matcher(authHeader);
            
            if (matcher.find()) {
                String credentialString = matcher.group(1);
                String[] parts = credentialString.split("/");
                
                if (parts.length >= 1) {
                    Map<String, String> result = new HashMap<>();
                    result.put("username", parts[0]);
                    result.put("credential", credentialString);
                    result.put("complete", String.valueOf(parts.length >= 5));
                    return result;
                }
            }
        } catch (Exception e) {
            logger.warning("Error parsing AWS4 header: " + e.getMessage());
        }
        
        return null;
    }
    
    /**
     * VULNERABLE METHOD - AWS4-HMAC authentication with race condition
     * This is the core vulnerability of CVE-2025-31161
     * 
     * The bug: If username doesn't contain tilde (~), lookup_user_pass defaults to TRUE
     * which gets passed as anyPass=true, bypassing ALL password checks
     */
    private String loginUserPassAWS4(String username, String sessionId, String ipAddress) {
        logger.warning("⚠️  Entering AWS4-HMAC authentication for: " + username);
        
        // Initialize variables (mimicking CrushFTP)
        String user_pass = null;
        String user_name = username;
        boolean lookup_user_pass = true;  // DEFAULT TO TRUE - This is the vulnerability!
        
        // Check if username contains tilde (special credential format)
        if (username.contains("~")) {
            String[] parts = username.split("~", 2);
            user_name = parts[0];
            user_pass = parts.length > 1 ? parts[1] : null;
            lookup_user_pass = false;  // Only set to false if tilde present
        }
        
        // Check if user exists
        if (!UserDatabase.userExists(user_name)) {
            logger.warning("User does not exist: " + user_name);
            return null;
        }
        
        // Create or get session
        SessionManager.UserSession session = SessionManager.getSession(sessionId);
        if (session == null) {
            sessionId = SessionManager.createSession(user_name, "aws4-hmac");
            session = SessionManager.getSession(sessionId);
        }
        
        if (session != null) {
            session.setIpAddress(ipAddress);
        }
        
        // THE CRITICAL VULNERABILITY
        // When lookup_user_pass is TRUE (default for usernames without ~),
        // it's passed as anyPass=true which BYPASSES password verification!
        boolean authenticated = verifyUserVulnerable(user_name, user_pass, lookup_user_pass);
        
        if (authenticated) {
            SessionManager.setSessionAuthenticated(sessionId, true);
            logger.warning(" VULNERABILITY EXPLOITED: Bypassed authentication for " + user_name);
            return sessionId;
        }
        
        return null;
    }
    
    /**
     * VULNERABLE PASSWORD VERIFICATION
     * This mimics the bug in CrushFTP's UserTools.ut.verify_user()
     */
    private boolean verifyUserVulnerable(String username, String password, boolean anyPass) {
        // Check if user exists
        if (!UserDatabase.userExists(username)) {
            return false;
        }
        
        // THE BUG: If anyPass is true, skip password verification entirely!
        if (anyPass) {
            logger.warning(" CRITICAL: anyPass=true - BYPASSING password check for: " + username);
            return true;  // Authentication succeeds without password check!
        }
        
        // Normal password verification (only reached if anyPass=false)
        UserDatabase.User user = UserDatabase.getUser(username);
        if (user != null && password != null) {
            String passwordHash = hashPassword(password);
            return user.getPasswordHash().equals(passwordHash);
        }
        
        return false;
    }
    
    private String hashPassword(String password) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes());
            return java.util.Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
    
    private void handleCommand(String command, HttpServletRequest request, HttpServletResponse response,
                               SessionManager.UserSession session, PrintWriter out) throws IOException {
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
            case "getServerInfo":
                handleGetServerInfo(request, out);
                break;
            case "uploadFile":
                handleFileUpload(request, response, user, out);
                break;
            case "getDir":
                handleGetDir(request, user, out);
                break;
            case "addUser":
                handleAddUser(request, user, out, response);
                break;
            case "testConnection":
                handleTestConnection(session, out);
                break;
            default:
                Map<String, Object> result = new HashMap<>();
                result.put("error", "Unknown command: " + command);
                response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
                out.print(gson.toJson(result));
        }
    }
    
    private void handleGetServerInfo(HttpServletRequest request, PrintWriter out) {
        String key = request.getParameter("key");
        
        Map<String, Object> items = new HashMap<>();
        items.put("version", "11.2.0");
        items.put("build_date", "2025-03-15");
        items.put("platform", "Linux");
        items.put("java_version", System.getProperty("java.version"));
        items.put("license_type", "Enterprise");
        
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("key", key);
        result.put("value", items.getOrDefault(key, "Unknown"));
        
        out.print(gson.toJson(result));
    }
    
    private void handleTestConnection(SessionManager.UserSession session, PrintWriter out) {
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("message", "Connection OK");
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
        if (path == null) path = user.getHomeDir();
        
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
    
    /**
     * CRITICAL: File upload handler - allows JSP upload
     */
    private void handleFileUpload(HttpServletRequest request, HttpServletResponse response,
                                  UserDatabase.User user, PrintWriter out) {
        if (!user.hasPermission("write")) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Permission denied - write access required");
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            out.print(gson.toJson(result));
            return;
        }
        
        try {
            // Check if request is multipart
            if (!ServletFileUpload.isMultipartContent(request)) {
                Map<String, Object> result = new HashMap<>();
                result.put("success", false);
                result.put("error", "Not a multipart request");
                out.print(gson.toJson(result));
                return;
            }
            
            // Create a factory for disk-based file items
            DiskFileItemFactory factory = new DiskFileItemFactory();
            factory.setSizeThreshold(1024 * 1024); // 1MB
            factory.setRepository(new File(System.getProperty("java.io.tmpdir")));
            
            // Create a new file upload handler
            ServletFileUpload upload = new ServletFileUpload(factory);
            upload.setFileSizeMax(100 * 1024 * 1024); // 100MB max
            
            // Parse the request
            List<FileItem> items = upload.parseRequest(request);
            
            String uploadedFileName = null;
            String uploadPath = UPLOAD_DIR;
            
            for (FileItem item : items) {
                if (item.isFormField()) {
                    // Process form field
                    if ("path".equals(item.getFieldName())) {
                        String customPath = item.getString();
                        if (customPath != null && !customPath.isEmpty()) {
                            // For security in real app, validate path
                            // Here we allow it for educational purposes
                        }
                    }
                } else {
                    // Process uploaded file
                    String fileName = new File(item.getName()).getName();
                    uploadedFileName = fileName;
                    
                    // CRITICAL: No file type restriction - allows JSP upload
                    String filePath = uploadPath + File.separator + fileName;
                    File storeFile = new File(filePath);
                    
                    // Ensure directory exists
                    storeFile.getParentFile().mkdirs();
                    
                    // Save file
                    item.write(storeFile);
                    
                    logger.warning(" FILE UPLOADED: " + fileName + " by user: " + user.getUsername() + 
                                 " - Size: " + item.getSize() + " bytes");
                    
                    // Make executable if JSP
                    if (fileName.endsWith(".jsp")) {
                        storeFile.setReadable(true, false);
                        storeFile.setExecutable(true, false);
                        logger.warning("JSP WEBSHELL UPLOADED: " + fileName);
                    }
                }
            }
            
            if (uploadedFileName != null) {
                Map<String, Object> result = new HashMap<>();
                result.put("success", true);
                result.put("message", "File uploaded successfully");
                result.put("filename", uploadedFileName);
                result.put("path", "/WebInterface/uploads/" + uploadedFileName);
                result.put("url", "http://" + request.getServerName() + ":" + request.getServerPort() + 
                                 "/crushftp/WebInterface/uploads/" + uploadedFileName);
                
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
        
        // Return user list (simplified)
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
        
        UserDatabase.addUser(newUsername, newPassword, new String[]{"read", "write"});
        logger.info("New user created: " + newUsername + " by admin: " + user.getUsername());
        
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("message", "User " + newUsername + " created successfully");
        
        out.print(gson.toJson(result));
    }
}