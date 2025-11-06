package com.crushftp.vulnerable;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class SessionManager {
    private static final Map<String, UserSession> sessions = new ConcurrentHashMap<>();
    private static final long SESSION_TIMEOUT = 30 * 60 * 1000;

    public static class UserSession {
        private String sessionId;
        private String username;
        private String authType;
        private long createdAt;
        private long lastActivity;
        private boolean authenticated;
        private String ipAddress;

        public UserSession(String sessionId, String username, String authType) {
            this.sessionId = sessionId;
            this.username = username;
            this.authType = authType;
            this.createdAt = System.currentTimeMillis();
            this.lastActivity = System.currentTimeMillis();
            this.authenticated = false;
        }

        public String getSessionId() {
            return sessionId;
        }

        public String getUsername() {
            return username;
        }

        public String getAuthType() {
            return authType;
        }

        public boolean isAuthenticated() {
            return authenticated;
        }

        public void setAuthenticated(boolean authenticated) {
            this.authenticated = authenticated;
        }

        public void setIpAddress(String ip) {
            this.ipAddress = ip;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public void updateActivity() {
            this.lastActivity = System.currentTimeMillis();
        }

        public boolean isExpired() {
            return (System.currentTimeMillis() - lastActivity) > SESSION_TIMEOUT;
        }
    }

    public static String createSession(String username, String authType) {
        String sessionId = UUID.randomUUID().toString();
        UserSession session = new UserSession(sessionId, username, authType);
        sessions.put(sessionId, session);
        return sessionId;
    }

    public static String createSessionWithId(String sessionId, String username, String authType) {
        UserSession session = new UserSession(sessionId, username, authType);
        sessions.put(sessionId, session);
        return sessionId;
    }

    public static UserSession getSession(String sessionId) {
        if (sessionId == null)
            return null;

        UserSession session = sessions.get(sessionId);
        if (session != null && session.isExpired()) {
            sessions.remove(sessionId);
            return null;
        }

        if (session != null) {
            session.updateActivity();
        }

        return session;
    }

    public static void removeSession(String sessionId) {
        sessions.remove(sessionId);
    }

    public static void setSessionAuthenticated(String sessionId, boolean authenticated) {
        UserSession session = sessions.get(sessionId);
        if (session != null) {
            session.setAuthenticated(authenticated);
        }
    }
}