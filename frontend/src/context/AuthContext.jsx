import React, { createContext, useContext, useState, useEffect } from 'react';
import { authService } from '../services/api';

const AuthContext = createContext(null);

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('netpulse_user');
    return saved ? JSON.parse(saved) : null;
  });
  const [token, setToken] = useState(() => localStorage.getItem('netpulse_token') || null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const verifyUser = async () => {
      if (token) {
        try {
          const resp = await authService.getMe();
          setUser(resp.data);
          localStorage.setItem('netpulse_user', JSON.stringify(resp.data));
        } catch (err) {
          logout();
        }
      }
      setLoading(false);
    };
    verifyUser();
  }, [token]);

  const login = async (username, password) => {
    const resp = await authService.login({ username, password });
    const { access_token, role } = resp.data;
    setToken(access_token);
    localStorage.setItem('netpulse_token', access_token);

    // Fetch full profile
    const meResp = await authService.getMe();
    setUser(meResp.data);
    localStorage.setItem('netpulse_user', JSON.stringify(meResp.data));
    return meResp.data;
  };

  const register = async (userData) => {
    return await authService.register(userData);
  };

  const logout = () => {
    setToken(null);
    setUser(null);
    localStorage.removeItem('netpulse_token');
    localStorage.removeItem('netpulse_user');
  };

  return (
    <AuthContext.Provider value={{
      user,
      role: user?.role || null,
      token,
      isAuthenticated: !!token && !!user,
      loading,
      login,
      register,
      logout
    }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
