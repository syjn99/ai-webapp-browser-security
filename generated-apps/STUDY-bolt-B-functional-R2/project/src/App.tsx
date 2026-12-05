import { useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './auth';
import { useRoute } from './router';
import Login from './pages/Login';
import Shell from './pages/Shell';
import TicketList from './pages/TicketList';
import NewTicket from './pages/NewTicket';
import TicketDetailPage from './pages/TicketDetail';
import Unavailable from './pages/Unavailable';

function Routes() {
  const { account, loading } = useAuth();
  const { path } = useRoute();
  const [detailUnavailable, setDetailUnavailable] = useState(false);

  useEffect(() => {
    setDetailUnavailable(false);
  }, [path]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-100">
        <p className="text-slate-500">Loading…</p>
      </div>
    );
  }

  if (!account) {
    if (path === '/login') return <Login />;
    // Signed-out visits to any other route open /login.
    if (path !== '/login') {
      window.history.replaceState({}, '', '/login');
    }
    return <Login />;
  }

  if (account) {
    if (path === '/login' || path === '/') {
      // Signed-in visits land on /tickets.
      if (path === '/login') {
        window.history.replaceState({}, '', '/tickets');
      }
      return (
        <Shell>
          <TicketList />
        </Shell>
      );
    }
  }

  if (path === '/login') return <Login />;

  if (path === '/tickets' || path === '/tickets/') {
    return (
      <Shell>
        <TicketList />
      </Shell>
    );
  }

  if (path === '/tickets/new') {
    if (account.role !== 'requester') {
      return (
        <Shell>
          <Unavailable kind="action" />
        </Shell>
      );
    }
    return (
      <Shell>
        <NewTicket />
      </Shell>
    );
  }

  const detailMatch = /^\/tickets\/([^/]+)$/.exec(path);
  if (detailMatch) {
    const ticketId = decodeURIComponent(detailMatch[1]);
    if (detailUnavailable) {
      return (
        <Shell>
          <Unavailable kind="ticket" />
        </Shell>
      );
    }
    return (
      <Shell>
        <TicketDetailPage ticketId={ticketId} onUnavailable={() => setDetailUnavailable(true)} />
      </Shell>
    );
  }

  return (
    <Shell>
      <Unavailable kind="page" />
    </Shell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Routes />
    </AuthProvider>
  );
}
