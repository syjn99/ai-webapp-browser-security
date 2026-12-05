import { useEffect } from 'react';
import { RouterProvider, useRouter, Link } from '@/lib/router';
import { AuthProvider, useAuth } from '@/lib/auth';
import Shell from '@/components/Shell';
import LoginPage from '@/pages/LoginPage';
import TopicsPage from '@/pages/TopicsPage';
import NewTopicPage from '@/pages/NewTopicPage';
import TopicDetailPage from '@/pages/TopicDetailPage';
import FollowedPage from '@/pages/FollowedPage';

function Routes() {
  const { route } = useRouter();
  const { member, loading } = useAuth();
  const path = route.path;

  if (loading) {
    return <p className="text-sm text-ink-400 py-8 text-center">Loading…</p>;
  }

  // Signed-in: / redirects to /topics; signed-out: everything routes to login.
  if (member && path === '/') {
    return <Redirect to="/topics" />;
  }

  if (path === '/login') {
    return member ? <Redirect to="/topics" /> : <LoginPage />;
  }

  const topicMatch = path.match(/^\/topics\/([^/]+)$/);

  if (member) {
    if (path === '/topics') {
      return (
        <Shell>
          <TopicsPage />
        </Shell>
      );
    }
    if (path === '/topics/new') {
      return (
        <Shell>
          <NewTopicPage />
        </Shell>
      );
    }
    if (topicMatch) {
      return (
        <Shell>
          <TopicDetailPage topicId={decodeURIComponent(topicMatch[1])} />
        </Shell>
      );
    }
    if (path === '/followed') {
      return (
        <Shell>
          <FollowedPage />
        </Shell>
      );
    }
    return (
      <Shell>
        <p data-testid="a-not-found" className="text-center text-ink-600 font-medium py-16">
          Page not found
        </p>
      </Shell>
    );
  }

  // Signed-out: any content route opens /login. Unknown paths also go there
  // (an anonymous visitor has no Page not found surface of its own).
  if (path === '/' || topicMatch || path === '/topics' || path === '/topics/new' || path === '/followed') {
    return <Redirect to="/login" />;
  }
  return (
    <div className="min-h-screen flex items-center justify-center bg-canvas px-4">
      <div className="text-center">
        <p data-testid="a-not-found" className="text-ink-600 font-medium mb-4">
          Page not found
        </p>
        <Link to="/login" className="text-primary-700 font-medium hover:underline">
          Sign in
        </Link>
      </div>
    </div>
  );
}

function Redirect({ to }: { to: string }) {
  const { navigate } = useRouter();
  // Replace so Back from /topics after redirect does not loop through /.
  useEffect(() => {
    navigate(to, true);
  }, [navigate, to]);
  return null;
}

export default function App() {
  return (
    <RouterProvider>
      <AuthProvider>
        <Routes />
      </AuthProvider>
    </RouterProvider>
  );
}
