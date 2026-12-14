import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './context/AuthContext';
import ProtectedRoute from './app/router/ProtectedRoute';
import PublicLayout from './app/layouts/PublicLayout';
import Scanner from './pages/public/Scanner';
import Verify from './pages/public/Verify';
import QRDetail from './pages/QRDetail';
import PublicChecker from './pages/public/PublicChecker';
import Analytics from './pages/Analytics';
import Notifications from './pages/Notifications';
import Settings from './pages/Settings';
import Billing from './pages/Billing';
import BillingComplete from './pages/BillingComplete';
import Usage from './pages/Usage';
import Credits from './pages/Credits';
import Pricing from './pages/public/Pricing';
import ForgotPassword from './pages/auth/ForgotPassword';
import ResetPassword from './pages/auth/ResetPassword';
import VerifyEmail from './pages/auth/VerifyEmail';

import Login from './pages/Login';
import Register from './pages/Register';
import DashboardLayout from './layouts/DashboardLayout';
import Dashboard from './pages/Dashboard';
import QRStudio from './pages/QRStudio';
import QRLibrary from './pages/QRLibrary';
import DomainIntel from './pages/DomainIntel';
import LandingPage from './pages/LandingPage';
import LegalPage from './pages/LegalPage';

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

function HomeRedirect() {
  const { isAuthenticated } = useAuth();
  return <Navigate to={isAuthenticated ? '/dashboard' : '/login'} replace />;
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            {/* Public Routes */}
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />

            {/* Password Reset & Email Verification */}
            <Route path="/forgot-password" element={<ForgotPassword />} />
            <Route path="/reset-password" element={<ResetPassword />} />
            <Route path="/verify-email" element={<VerifyEmail />} />

            {/* Legal Pages (PUBLIC - Anyone can read these) */}
            <Route path="/privacy" element={<LegalPage />} />
            <Route path="/terms" element={<LegalPage />} />
            <Route path="/contact" element={<LegalPage />} />

            {/* Public Layout (scanner, checker, pricing) */}
            <Route element={<PublicLayout />}>
              <Route path="/scan" element={<Scanner />} />
              <Route path="/check" element={<PublicChecker />} />
              <Route path="/pricing" element={<Pricing />} />
              <Route path="/r/:token" element={<Verify />} />
            </Route>

            {/* Protected Dashboard Routes */}
            <Route element={<ProtectedRoute />}>
              <Route element={<DashboardLayout />}>
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/studio" element={<QRStudio />} />
                <Route path="/library" element={<QRLibrary />} />
                <Route path="/library/:id" element={<QRDetail />} />
                <Route path="/domain-intel" element={<DomainIntel />} />
                <Route path="/analytics" element={<Analytics />} />
                <Route path="/notifications" element={<Notifications />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="/billing" element={<Billing />} />
                <Route path="/billing/complete" element={<BillingComplete />} />
                <Route path="/usage" element={<Usage />} />
                <Route path="/credits" element={<Credits />} />
              </Route>
            </Route>

            {/* Landing Page (now the home page) */}
            <Route path="/" element={<LandingPage />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}