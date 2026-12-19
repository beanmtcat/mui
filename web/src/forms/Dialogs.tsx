import { useApp } from "../app/context";
import CertificateDialog from "./CertificateDialog";
import CustomerDialog from "./CustomerDialog";
import ForwardDialog from "./ForwardDialog";
import NodeDialog from "./NodeDialog";
import NodeImportDialog from "./NodeImportDialog";
import NodeMigrateDialog from "./NodeMigrateDialog";
import { BatchDialog, InstallDialog, NodeTraffic, SubscriptionTraffic } from "./Overlays";
import RelayOverrideDialog from "./RelayOverrideDialog";
import RouteDialog from "./RouteDialog";
import RuleDialog from "./RuleDialog";
import ServerDialog from "./ServerDialog";
import ServerFaultDialog from "./ServerFaultDialog";
import ServerIDSDialog from "./ServerIDSDialog";
import ServerMigrateDialog from "./ServerMigrateDialog";
import SubscriptionDialog from "./SubscriptionDialog";
import TemplateDialog from "./TemplateDialog";

// Each dialog owns its form, so typing re-renders the dialog and not the page
// behind it. Reopening starts from a fresh form because the object is new.
function EditDialog() {
  const { modal } = useApp();
  if (!modal) return null;
  switch (modal.kind) {
    case "relay": return <RelayOverrideDialog key={`${modal.from || ""}:${modal.to}`} from={modal.from} to={modal.to} routeId={modal.routeId} />;
    case "serverFault": return <ServerFaultDialog key={modal.serverId} serverId={modal.serverId} />;
    case "serverIDS": return <ServerIDSDialog key={modal.serverId} serverId={modal.serverId} initialTab={modal.tab} />;
    case "server": return <ServerDialog key={modal.form.id || "new"} initial={modal.form} />;
    case "serverMigrate": return <ServerMigrateDialog key={modal.serverId} serverId={modal.serverId} />;
    case "node": return <NodeDialog key={modal.form.id || "new"} initial={modal.form} templateId={modal.templateId} />;
    case "nodeMigrate": return <NodeMigrateDialog key={modal.nodeId} nodeId={modal.nodeId} />;
    case "nodeImport": return <NodeImportDialog />;
    case "template": return <TemplateDialog initial={modal.form} />;
    case "certificate": return <CertificateDialog initial={modal.form} />;
    case "rule": return <RuleDialog initial={modal.form} />;
    case "forward": return <ForwardDialog initial={modal.form} targets={modal.targets} />;
    case "route": return <RouteDialog initial={modal.form} />;
    case "subscription": return <SubscriptionDialog initial={modal.form} />;
    case "customer": return <CustomerDialog initial={modal.form} />;
  }
}

export default function Dialogs() {
  return <>
    <InstallDialog />
    <EditDialog />
    <NodeTraffic />
    <SubscriptionTraffic />
    <BatchDialog />
  </>;
}
