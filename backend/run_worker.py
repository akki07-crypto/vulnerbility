from celery_app import celery_app

if __name__ == '__main__':
    # Start Celery worker programmatically (with solo pool for Windows compatibility)
    celery_app.worker_main(['worker', '--loglevel=info', '-P', 'solo'])
