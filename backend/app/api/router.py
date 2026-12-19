"""Central router aggregator for CyberLab Phase 3 API."""

from fastapi import APIRouter

from app.api.auth import router as auth_router
from app.api.database import router as database_router
from app.api.system import router as system_router
from app.api.unified import router as unified_router
from app.modules.droid_audit.router import router as droidaudit_router
from app.modules.forensics.router import router as forensics_router
from app.modules.link_guard.router import router as linkguard_router
from app.modules.malware_lab.router import router as malware_router
from app.modules.net_watch.router import router as netwatch_router
from app.modules.network_scanner.router import router as network_router
from app.modules.reports.router import router as reports_router
from app.modules.web_security.router import router as websec_router
from app.modules.win_monitor.router import router as winmonitor_router
from app.tools.file_analyzer.router import router as tool_file_router
from app.tools.network_scanner.router import router as tool_network_router
from app.tools.traffic_analyzer.router import router as tool_traffic_router
from app.tools.vuln_scanner.router import router as tool_vuln_router
from app.tools.web_recon.router import router as tool_recon_router

api_router = APIRouter()

# Core platform & auth
api_router.include_router(system_router)
api_router.include_router(database_router)
api_router.include_router(unified_router)
api_router.include_router(auth_router)

# Phase 7 Real Security Tool Engines
api_router.include_router(tool_network_router)
api_router.include_router(tool_recon_router)
api_router.include_router(tool_vuln_router)
api_router.include_router(tool_file_router)
api_router.include_router(tool_traffic_router)

# 9 Cybersecurity Modules
api_router.include_router(network_router)
api_router.include_router(websec_router)
api_router.include_router(linkguard_router)
api_router.include_router(droidaudit_router)
api_router.include_router(winmonitor_router)
api_router.include_router(malware_router)
api_router.include_router(netwatch_router)
api_router.include_router(forensics_router)
api_router.include_router(reports_router)

