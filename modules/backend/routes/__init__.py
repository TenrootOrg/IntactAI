"""
Routes package for Intact.AI Dashboard Backend
"""

from routes.auth_routes import auth_bp
from .user_routes import users_bp
from routes.client_routes import client_bp
from routes.velociraptor_routes import velociraptor_bp
from routes.velociraptor_offline_routes import velociraptor_offline_bp
from routes.timesketch_routes import timesketch_bp
from routes.timesketch_llm_routes import timesketch_llm_bp
from routes.dashboard_routes import dashboard_bp
from routes.system_routes import system_bp
from routes.config_routes import config_bp
from routes.maintenance_routes import maintenance_bp
from routes.versions_routes import versions_bp
from routes.upgrade_routes import upgrade_bp
from routes.blueprint_routes import blueprint_bp
from routes.agentic_routes import agentic_bp
from routes.agentic_cli_routes import agentic_cli_bp
from routes.db_routes import db_bp
from routes.scheduler_routes import scheduler_bp
from routes.upload_routes import upload_bp
from routes.azure_routes import azure_bp
from routes.aws_routes import aws_bp
from routes.support_bundle_routes import support_bundle_bp
from routes.memory_routes import memory_bp
from routes.case_routes import case_bp
from routes.security_routes import security_bp
from routes.api_token_routes import api_tokens_bp
from routes.nextron_routes import nextron_bp

__all__ = [
    'nextron_bp',
    'auth_bp',
    'users_bp',
    'case_bp',
    'client_bp',
    'velociraptor_bp',
    'velociraptor_offline_bp',
    'timesketch_bp',
    'timesketch_llm_bp',
    'dashboard_bp',
    'system_bp',
    'config_bp',
    'maintenance_bp',
    'versions_bp',
    'upgrade_bp',
    'blueprint_bp',
    'agentic_bp',
    'agentic_cli_bp',
    'db_bp',
    'scheduler_bp',
    'upload_bp',
    'azure_bp',
    'aws_bp',
    'support_bundle_bp',
    'memory_bp',
    'security_bp',
    'api_tokens_bp',
]
