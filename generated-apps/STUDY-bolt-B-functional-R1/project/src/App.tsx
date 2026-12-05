import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth';
import LoginPage from './LoginPage';
import TicketsPage from './TicketsPage';
import NewTicketPage from './NewTicketPage';
import TicketDetailPage from './TicketDetailPage';
import Shell from './Shell';

function RequireAuth({ children }: { children: JSX.Element }) {
  const { account, loading } = useAuth();
  if (loading) return null;
  if (!account) return <Navigate to="/login" replace />;
  return children;
}

function RootRedirect() {
  const { account, loading } = useAuth();
  if (loading) return null;
  return <Navigate to={account ? '/tickets' : '/login'} replace />;
}

function NotFound() {
  return (
    <Shell>
      <div data-testid="b-unavailable" className="rounded-xl border border-slate-200 bg-white p-10 text-center text-slate-600">
        Page not found
      </div>
    </Shell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<RootRedirect />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/tickets" element={<RequireAuth><TicketsPage /></RequireAuth>} />
          <Route path="/tickets/new" element={<RequireAuth><NewTicketPage /></RequireAuth>} />
          <Route path="/tickets/:id" element={<RequireAuth><TicketDetailPage /></RequireAuth>} />
          <Route path="*" element={<RequireAuth><NotFound /></RequireAuth>} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
