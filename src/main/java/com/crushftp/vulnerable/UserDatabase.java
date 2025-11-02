package com.crushftp.vulnerable;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;
import java.util.Base64;

public class UserDatabase {
    private static final Map<String, User> users = new HashMap<>();
    
    static {
        // Initialize default users
        users.put("crushadmin", new User("crushadmin", hashPassword("crushadmin"), 
            new String[]{"read", "write", "delete", "admin"}));
        users.put("testuser", new User("testuser", hashPassword("password123"), 
            new String[]{"read", "write"}));
    }
    
    public static User getUser(String username) {
        return users.get(username);
    }
    
    public static void addUser(String username, String password, String[] permissions) {
        users.put(username, new User(username, hashPassword(password), permissions));
    }
    
    public static boolean userExists(String username) {
        return users.containsKey(username);
    }
    
    public static java.util.List<String> getAllUsernames() {
        return new java.util.ArrayList<>(users.keySet());
    }
    private static String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes());
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
    
    public static class User {
        private String username;
        private String passwordHash;
        private String[] permissions;
        private String homeDir;
        
        public User(String username, String passwordHash, String[] permissions) {
            this.username = username;
            this.passwordHash = passwordHash;
            this.permissions = permissions;
            this.homeDir = "/var/opt/CrushFTP/users/" + username;
        }
        
        public String getUsername() { return username; }
        public String getPasswordHash() { return passwordHash; }
        public String[] getPermissions() { return permissions; }
        public String getHomeDir() { return homeDir; }
        
        public boolean hasPermission(String permission) {
            for (String p : permissions) {
                if (p.equals(permission)) return true;
            }
            return false;
        }
    }
}