import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useAuth } from './context/AuthContext';
import { MainLayout } from './layouts/MainLayout';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { DashboardPage } from './pages/DashboardPage';
import { LiveCapturePage } from './pages/LiveCapturePage';
import { PcapUploadPage } from './pages/PcapUploadPage';
import { PacketExplorerPage } from './pages/PacketExplorerPage';
import { NetworkFlowPage } from './pages/NetworkFlowPage';
import { AdvancedSearchPage } from './pages/AdvancedSearchPage';
import { SecurityAlertsPage } from './pages/SecurityAlertsPage';
import { CaptureHistoryPage } from './pages/CaptureHistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { UserManagementPage } from './pages/UserManagementPage';
import { SettingsPage } from './pages/SettingsPage';
import { ProfilePage } from './pages/ProfilePage';
import { LoadingSpinner } from './components/LoadingSpinner';

const ProtectedRoute = ({ children, requiredRoles }) => {
  const { isAuthenticated, loading, role } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#0a0e17] flex items-center justify-center">
        <LoadingSpinner label="Authenticating Operator Session..." />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (requiredRoles && !requiredRoles.includes(role)) {
    return <Navigate to="/dashboard" replace />;
  }

  return children;
};

export const App = () => {
  return (
    <BrowserRouter>
      <Routes>
        {/* Public Routes */}
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />

        {/* Protected Dashboard Routes */}
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <MainLayout />
            </ProtectedRoute>
          }
        >
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="dashboard" element={<DashboardPage />} />
          <Route path="capture" element={<LiveCapturePage />} />
          <Route path="upload" element={<PcapUploadPage />} />
          <Route path="packets" element={<PacketExplorerPage />} />
          <Route path="flows" element={<NetworkFlowPage />} />
          <Route path="search" element={<AdvancedSearchPage />} />
          <Route path="alerts" element={<SecurityAlertsPage />} />
          <Route path="history" element={<CaptureHistoryPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route
            path="users"
            element={
              <ProtectedRoute requiredRoles={['ADMIN']}>
                <UserManagementPage />
              </ProtectedRoute>
            }
          />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="profile" element={<ProfilePage />} />
        </Route>

        {/* Catch-all fallback */}
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </BrowserRouter>
  );
};

export default App;
