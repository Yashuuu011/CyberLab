import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppLayout } from './components/layout/AppLayout';
import DashboardPage from './pages/DashboardPage';
import FileAnalyzerPage from './pages/FileAnalyzerPage';
import NetworkScannerPage from './pages/NetworkScannerPage';
import ReportsPage from './pages/ReportsPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import SettingsPage from './pages/SettingsPage';
import TrafficAnalyzerPage from './pages/TrafficAnalyzerPage';
import VulnerabilityScannerPage from './pages/VulnerabilityScannerPage';
import WebReconPage from './pages/WebReconPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppLayout />}>
          <Route index element={<DashboardPage />} />
          <Route path="network-scanner" element={<NetworkScannerPage />} />
          <Route path="web-recon" element={<WebReconPage />} />
          <Route path="vulnerability-scanner" element={<VulnerabilityScannerPage />} />
          <Route path="file-analyzer" element={<FileAnalyzerPage />} />
          <Route path="traffic-analyzer" element={<TrafficAnalyzerPage />} />
          <Route path="scan-history" element={<ScanHistoryPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
