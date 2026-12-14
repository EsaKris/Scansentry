import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from './context/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';
import PublicLayout from './layouts/PublicLayout';
import DashboardLayout from './layouts/DashboardLayout';

// Public Pages
import LandingPage from './pages/LandingPage';
import Login from './pages/Login';
import Register from './pages/Register';
import Scanner from './pages/Scanner';
import DomainCheckerPage from './pages/DomainCheckerPage';
import Pricing from './pages/Pricing';
import LegalPage from './pages/LegalPage';

// Protected Pages
import Dashboard from './pages/Dashboard';
import QRStudio from './pages/QRStudio';
import QRLibrary from './pages/QRLibrary';
import DomainIntel from './pages/DomainIntel';
import Settings from './pages/Settings';
import Analytics from './pages/Analytics';
import Billing from './pages/Billing';
// ... etc

const queryClient = new QueryClient();

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            {/* Public Routes (No Login Required) */}
            <Route element={<PublicLayout />}>
              <Route path="/scan" element={<Scanner />} />
              <Route path="/check" element={<DomainCheckerPage />} />
              <Route path="/pricing" element={<Pricing />} />
            </Route>

            <Route path="/" element={<LandingPage />} />
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/privacy" element={<LegalPage />} />
            <Route path="/terms" element={<LegalPage />} />
            <Route path="/contact" element={<LegalPage />} />

            {/* Protected Routes (Requires Login) */}
            <Route element={<ProtectedRoute />}>
              <Route element={<DashboardLayout />}>
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/studio" element={<QRStudio />} />
                <Route path="/library" element={<QRLibrary />} />
                <Route path="/domain-intel" element={<DomainIntel />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="/analytics" element={<Analytics />} />
                <Route path="/billing" element={<Billing />} />
              </Route>
            </Route>
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}