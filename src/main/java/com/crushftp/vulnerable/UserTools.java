package com.crushftp.vulnerable;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.logging.Logger;

/**
 * UserTools class - mimics CrushFTP's UserTools.java
 * Contains the CRITICAL vulnerability in verify_user() method
 */
public class UserTools {
    private static final Logger logger = Logger.getLogger(UserTools.class.getName());

    /**
     * VULNERABLE METHOD: verify_user()
     * This is the UserTools.ut.verify_user() method from CrushFTP
     * 
     * THE CRITICAL VULNERABILITY:
     * 
     * if (anyPass && user.getProperty("username").equalsIgnoreCase(the_user)) {
     * return user; // Authentication succeeds without any password check
     * }
     * 
     * When anyPass is TRUE, password verification is COMPLETELY BYPASSED!
     */
    public static UserDatabase.User verify_user(String the_user, String the_password, boolean anyPass) {
        // Get user from database
        UserDatabase.User user = UserDatabase.getUser(the_user);

        if (user == null) {
            logger.warning("User not found in database");
            return null;
        }

        // THE VULNERABILITY: If anyPass is true, skip ALL password verification
        if (anyPass && user.getUsername().equalsIgnoreCase(the_user)) {
            logger.warning("[WARN] AUTHENTICATION BYPASS TRIGGERED");
            return user; // Return user WITHOUT checking password!
        }

        // Normal path: Verify password
        logger.info("anyPass is FALSE - performing normal password verification");

        if (user.getUsername().equalsIgnoreCase(the_user) &&
                check_pass_variants(user.getPasswordHash(), the_password)) {
            logger.info("Password verified successfully");
            return user;
        }

        logger.warning("Password verification failed");
        return null;
    }

    /**
     * Check password variants - mimics CrushFTP's password checking
     */
    private static boolean check_pass_variants(String stored_hash, String provided_password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(provided_password.getBytes());
            String provided_hash = Base64.getEncoder().encodeToString(hash);
            return stored_hash.equals(provided_hash);
        } catch (Exception e) {
            return false;
        }
    }
}