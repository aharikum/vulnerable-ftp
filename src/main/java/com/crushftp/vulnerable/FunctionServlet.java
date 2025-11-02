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
        // Check for existing session cookie
        Cookie[] cookies = request.getCookies();
        String sessionId = null;
        
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if ("CrushAuth".equals(cookie.getName())) {
                    sessionId = cookie.getValue();
                    break;
                }
            }
        }
        
        // Check Authorization header for AWS4-HMAC
        String authHeader = request.getHeader("Authorization");
        
        if (authHeader != null && authHeader.contains("AWS4-HMAC-SHA256")) {
            // Parse AWS4-HMAC header
            Map<String, String> aws4Data = parseAWS4Header(authHeader);
            
            if (aws4Data != null) {
                String username = aws4Data.get("username");
                String credentialString = aws4Data.get("credential");
                
                logger.info("AWS4-HMAC authentication attempt for user: " + username);
                
                // Check if session already exists
                if (sessionId != null) {
                    SessionManager.UserSession existingSession = SessionManager.getSession(sessionId);
                    if (existingSession != null && existingSession.getUsername().equals(username)) {
                        return existingSession;
                    }
                }
                
                // VULNERABLE: Call loginuserpass with AWS4-HMAC
                String newSessionId = loginUserPassAWS4(username, credentialString, request.getRemoteAddr());
                
                if (newSessionId != null) {
                    return SessionManager.getSession(newSessionId);
                }
            }
        }
        
        // Check existing session
        if (sessionId != null) {
            return SessionManager.getSession(sessionId);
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
     */
    private String loginUserPassAWS4(String username, String credentialString, String ipAddress) {
        // Create session BEFORE validation completes (VULNERABILITY)
        String sessionId = SessionManager.createSession(username, "aws4-hmac");
        SessionManager.UserSession session = SessionManager.getSession(sessionId);
        
        if (session != null) {
            session.setIpAddress(ipAddress);
        }
        
        logger.info("AWS4-HMAC credential string: " + credentialString);
        
        // Check if credential is malformed (ends with /)
        if (credentialString.endsWith("/")) {
            logger.warning("VULNERABILITY EXPLOITED: Malformed AWS4 credential ending with / for user: " + username);
            
            // RACE CONDITION WINDOW
            try {
                Thread.sleep(5); // Small delay mimicking CrushFTP processing
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            
            // THE BUG: Session gets authenticated even though validation didn't complete
            SessionManager.setSessionAuthenticated(sessionId, true);
            return sessionId;
        }
        
        // Normal AWS4 validation (simplified)
        String[] parts = credentialString.split("/");
        if (parts.length >= 5) {
            // Validate user exists
            if (UserDatabase.userExists(username)) {
                SessionManager.setSessionAuthenticated(sessionId, true);
                return sessionId;
            }
        }
        
        return null;
    }
    
    /**
     * Handle various CrushFTP API commands
     */
    private void handleCommand(String command, HttpServletRequest request, HttpServletResponse response,
                               SessionManager.UserSession session, PrintWriter out) throws IOException {
        
        UserDatabase.User user = UserDatabase.getUser(session.getUsername());
        
        switch (command) {
            case "getServerInfo":
                handleGetServerInfo(session, out);
                break;
                
            case "getServerItem":
                handleGetServerItem(request, out);
                break;
                
            case "testConnection":
                handleTestConnection(session, out);
                break;
                
            case "getDir":
                handleGetDir(request, user, out);
                break;
                
            case "uploadFile":
                handleFileUpload(request, response, user, out);
                break;
                
            case "getUserList":
                handleGetUserList(user, out, response);
                break;
                
            case "addUser":
                handleAddUser(request, user, out, response);
                break;
                
            default:
                Map<String, Object> result = new HashMap<>();
                result.put("success", false);
                result.put("error", "Unknown command: " + command);
                response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
                out.print(gson.toJson(result));
        }
    }
    
    private void handleGetServerInfo(SessionManager.UserSession session, PrintWriter out) {
        Map<String, Object> result = new HashMap<>();
        result.put("success", true);
        result.put("serverVersion", "10.8.3");
        result.put("serverBuild", "10_8_3_0");
        result.put("serverOS", "Linux");
        result.put("javaVersion", System.getProperty("java.version"));
        result.put("maxMemory", Runtime.getRuntime().maxMemory() / (1024 * 1024) + "MB");
        result.put("currentUser", session.getUsername());
        result.put("serverTime", System.currentTimeMillis());
        
        out.print(gson.toJson(result));
    }
    
    private void handleGetServerItem(HttpServletRequest request, PrintWriter out) {
        String key = request.getParameter("key");
        Map<String, String> items = new HashMap<>();
        items.put("server_version", "10.8.3");
        items.put("build_number", "10_8_3_0");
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
                    
                    logger.warning("FILE UPLOADED: " + fileName + " by user: " + user.getUsername() + 
                                 " - Size: " + item.getSize() + " bytes");
                }
            }
            
            if (uploadedFileName != null) {
                Map<String, Object> result = new HashMap<>();
                result.put("success", true);
                result.put("message", "File uploaded successfully");
                result.put("filename", uploadedFileName);
                result.put("path", "/WebInterface/uploads/" + uploadedFileName);
                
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
        List<String> usernames = Arrays.asList("crushadmin", "testuser");
        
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