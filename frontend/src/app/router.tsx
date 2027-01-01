import { Suspense, lazy, type ReactNode } from 'react';
import type { RouteObject } from 'react-router-dom';
import { createBrowserRouter, createMemoryRouter } from 'react-router-dom';
import { AppShell, ShellErrorFallback } from './AppShell';
import { RequireAuth } from '../features/auth/AuthProvider';
import { LoadingPanel } from '../components/ui/primitives';

const OverviewPage = lazy(() =>
  import('../pages/OverviewPage').then((m) => ({ default: m.OverviewPage }))
);
const EventsPage = lazy(() =>
  import('../pages/EventsPage').then((m) => ({ default: m.EventsPage }))
);
const DetectionsPage = lazy(() =>
  import('../pages/DetectionsPage').then((m) => ({ default: m.DetectionsPage }))
);
const RulesPage = lazy(() =>
  import('../pages/RulesPage').then((m) => ({ default: m.RulesPage }))
);
const WebsitesPage = lazy(() =>
  import('../pages/WebsitesPage').then((m) => ({ default: m.WebsitesPage }))
);
const WebsiteDetailPage = lazy(() =>
  import('../pages/WebsiteDetailPage').then((m) => ({ default: m.WebsiteDetailPage }))
);
const IntegrationsPage = lazy(() =>
  import('../pages/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage }))
);
const ScansPage = lazy(() =>
  import('../pages/ScansPage').then((m) => ({ default: m.ScansPage }))
);
const FindingsPage = lazy(() =>
  import('../pages/FindingsPage').then((m) => ({ default: m.FindingsPage }))
);
const IncidentsPage = lazy(() =>
  import('../pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage }))
);
const IncidentDetailPage = lazy(() =>
  import('../pages/IncidentDetailPage').then((m) => ({ default: m.IncidentDetailPage }))
);
const ResponsePage = lazy(() =>
  import('../pages/ResponsePage').then((m) => ({ default: m.ResponsePage }))
);
const AuditPage = lazy(() =>
  import('../pages/AuditPage').then((m) => ({ default: m.AuditPage }))
);
const IntelPage = lazy(() =>
  import('../pages/IntelPage').then((m) => ({ default: m.IntelPage }))
);
const SettingsPage = lazy(() =>
  import('../pages/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);
const LoginPage = lazy(() =>
  import('../pages/LoginPage').then((m) => ({ default: m.LoginPage }))
);

function withRouteSuspense(element: ReactNode) {
  return (
    <Suspense
      fallback={
        <div className="p-6">
          <LoadingPanel rows={5} />
        </div>
      }
    >
      {element}
    </Suspense>
  );
}

export const appRoutes: RouteObject[] = [
  {
    path: '/',
    element: (
      <RequireAuth>
        <AppShell />
      </RequireAuth>
    ),
    errorElement: <ShellErrorFallback />,
    children: [
      { path: '', element: withRouteSuspense(<OverviewPage />) },
      { path: 'events', element: withRouteSuspense(<EventsPage />) },
      { path: 'detections', element: withRouteSuspense(<DetectionsPage />) },
      { path: 'rules', element: withRouteSuspense(<RulesPage />) },
      { path: 'websites', element: withRouteSuspense(<WebsitesPage />) },
      { path: 'websites/:siteId', element: withRouteSuspense(<WebsiteDetailPage />) },
      { path: 'integrations', element: withRouteSuspense(<IntegrationsPage />) },
      { path: 'scans', element: withRouteSuspense(<ScansPage />) },
      { path: 'findings', element: withRouteSuspense(<FindingsPage />) },
      { path: 'incidents', element: withRouteSuspense(<IncidentsPage />) },
      { path: 'incidents/:incidentId', element: withRouteSuspense(<IncidentDetailPage />) },
      { path: 'response', element: withRouteSuspense(<ResponsePage />) },
      { path: 'audit', element: withRouteSuspense(<AuditPage />) },
      { path: 'intel', element: withRouteSuspense(<IntelPage />) },
      { path: 'settings', element: withRouteSuspense(<SettingsPage />) },
    ],
  },
  {
    path: '/login',
    element: withRouteSuspense(<LoginPage />),
  },
];

export const routes = appRoutes;

export const router =
  typeof document !== 'undefined'
    ? createBrowserRouter(appRoutes)
    : createMemoryRouter(appRoutes);
