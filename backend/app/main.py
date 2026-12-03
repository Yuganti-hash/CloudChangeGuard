"""FastAPI application entrypoint for CloudChangeGuard."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import build_v1_router, root_router
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.services.pubsub_consumer_service import get_pubsub_consumer_manager


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Manage graceful startup and shutdown for optional Pub/Sub event consumer."""
    settings = get_settings()
    consumer = get_pubsub_consumer_manager()
    consumer.start(settings)
    try:
        yield
    finally:
        consumer.stop()


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Predictive Cloud Security and Attack-Path Analysis System",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(application)

    application.include_router(root_router)
    application.include_router(build_v1_router(), prefix=settings.api_v1_prefix)

    return application


app = create_app()
