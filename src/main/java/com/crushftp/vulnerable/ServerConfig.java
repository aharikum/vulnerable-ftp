package com.crushftp.vulnerable;

import java.util.HashMap;
import java.util.Map;

/**
 * ServerConfig - Security configuration for CrushFTP
 * 
 * This class implements the fix from CrushFTP 11.3.1
 * Reference: ProjectDiscovery article "Understanding the Fix" section
 */
public class ServerConfig {
    private static final Map<String, String> config = new HashMap<>();

    static {
        // NEW SECURITY PARAMETER (from the fix)
        // When set to false, blocks the vulnerable AWS4-HMAC authentication path
        // This corresponds to CrushFTP's "s3_auth_lookup_password_supported" setting
        config.put("s3_auth_lookup_password_supported", "false");
    }

    /**
     * Get boolean configuration value
     * Mimics CrushFTP's ServerStatus.BG() method
     */
    public static boolean getBooleanConfig(String key) {
        String value = config.get(key);
        return value != null && value.equalsIgnoreCase("true");
    }

    /**
     * Set configuration value (for testing/demonstration)
     */
    public static void setConfig(String key, String value) {
        config.put(key, value);
    }
}