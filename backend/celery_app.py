from celery import Celery
import os
from dotenv import load_dotenv

load_dotenv()

# Redis URL – use environment variable
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')

celery_app = Celery(
    'vulnshiled',
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=['tasks']  # This tells Celery where to find tasks
)

# Optional: Configure Celery settings
celery_app.conf.update(
    task_serializer='json',
    accept_content=['json'],
    result_serializer='json',
    timezone='UTC',
    enable_utc=True,
    task_track_started=True,
    task_time_limit=600,        # 10 minutes max
    task_soft_time_limit=500,   # 8 minutes soft limit
    worker_prefetch_multiplier=1,  # Fair task distribution
    task_acks_late=True,        # Ack after task completes
    task_reject_on_worker_lost=True,
)
