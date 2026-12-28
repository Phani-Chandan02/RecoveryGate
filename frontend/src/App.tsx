import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./hooks/AuthProvider";
import { AppShell } from "./layouts/AppShell";
import { ExecutiveOverviewPage } from "./pages/ExecutiveOverviewPage";
import { ApplicationInventoryPage } from "./pages/ApplicationInventoryPage";
import { DependencyExplorerPage } from "./pages/DependencyExplorerPage";
import { ContractStudioPage } from "./pages/ContractStudioPage";
import { RecoveryPointsPage } from "./pages/RecoveryPointsPage";
import { RecoveryDrillsPage } from "./pages/RecoveryDrillsPage";
import { IncidentWorkspacePage } from "./pages/IncidentWorkspacePage";
import { RecoveryAssurancePage } from "./pages/RecoveryAssurancePage";
import { EvidenceReportsPage } from "./pages/EvidenceReportsPage";
import { AuditSettingsPage } from "./pages/AuditSettingsPage";

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/" element={<ExecutiveOverviewPage />} />
            <Route path="/applications" element={<ApplicationInventoryPage />} />
            <Route path="/dependencies" element={<DependencyExplorerPage />} />
            <Route path="/contracts" element={<ContractStudioPage />} />
            <Route path="/recovery-points" element={<RecoveryPointsPage />} />
            <Route path="/drills" element={<RecoveryDrillsPage />} />
            <Route path="/incidents" element={<IncidentWorkspacePage />} />
            <Route path="/assurance" element={<RecoveryAssurancePage />} />
            <Route path="/reports" element={<EvidenceReportsPage />} />
            <Route path="/settings" element={<AuditSettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
