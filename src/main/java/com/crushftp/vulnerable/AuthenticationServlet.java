package com.crushftp.vulnerable;

import com.google.gson.Gson;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;
import java.io.IOException;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

@WebServlet(name = "AuthenticationServlet", urlPatterns = {"/WebInterface/login/"})
public class AuthenticationServlet extends HttpServlet {
    private static final Logger logger = Logger.getLogger(AuthenticationServlet.class.getName());
    private final Gson gson = new Gson();
    
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) 
            throws ServletException, IOException {
        
        String username = request.getParameter("user");
        String password = request.getParameter("password");
        
        response.setContentType("application/json");
        PrintWriter out = response.getWriter();
        
        if (username == null || password == null || username.isEmpty() || password.isEmpty()) {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Username and password required");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            out.print(gson.toJson(result));
            return;
        }
        
        // Call the vulnerable loginuserpass method
        String sessionId = loginUserPass(username, password, "standard", request.getRemoteAddr());
        
        if (sessionId != null) {
            // Set session cookie
            Cookie cookie = new Cookie("CrushAuth", sessionId);
            cookie.setMaxAge(30 * 60); // 30 minutes
            cookie.setPath("/");
            response.addCookie(cookie);
            
            Map<String, Object> result = new HashMap<>();
            result.put("success", true);
            result.put("message", "Authentication successful");
            result.put("session_id", sessionId);
            
            out.print(gson.toJson(result));
            logger.info("User authenticated: " + username);
        } else {
            Map<String, Object> result = new HashMap<>();
            result.put("success", false);
            result.put("error", "Invalid credentials");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            out.print(gson.toJson(result));
            logger.warning("Failed authentication attempt for: " + username);
        }
    }
    
    /**
     * VULNERABLE METHOD - Mimics CrushFTP's loginuserpass() function
     * Contains the race condition vulnerability from CVE-2025-31161
     */
    private String loginUserPass(String username, String password, String authType, String ipAddress) {
        // Create session BEFORE authentication completes (THE VULNERABILITY)
        String sessionId = SessionManager.createSession(username, authType);
        SessionManager.UserSession session = SessionManager.getSession(sessionId);
        
        if (session != null) {
            session.setIpAddress(ipAddress);
        }
        
        // Now perform authentication
        UserDatabase.User user = UserDatabase.getUser(username);
        
        if (user != null) {
            String passwordHash = hashPassword(password);
            
            if (user.getPasswordHash().equals(passwordHash)) {
                // Authentication successful
                SessionManager.setSessionAuthenticated(sessionId, true);
                return sessionId;
            }
        }
        
        // Authentication failed - but session still exists briefly (race condition window)
        return null;
    }
    
    private String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes());
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}