import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider } from 'react-router-dom';
import { AuthProvider } from './features/auth/AuthProvider';
import { getSessionVersion, subscribeSession } from './lib/auth/session';
import { router } from './app/router';
import { ThemeProvider } from './theme/ThemeProvider';
import { RevealProvider } from './reveal/RevealProvider';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5000,
    },
  },
});

let cachedSession = getSessionVersion();
const unsubscribe = subscribeSession(() => {
  if (cachedSession !== getSessionVersion()) {
    cachedSession = getSessionVersion();
    queryClient.clear();
  }
});
if (import.meta.hot) import.meta.hot.dispose(unsubscribe);

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <RevealProvider>
          <AuthProvider>
            <RouterProvider router={router} />
          </AuthProvider>
        </RevealProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}
