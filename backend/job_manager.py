import os
import uuid
import logging
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from deep_scan import DeepScanEngine

logger = logging.getLogger(__name__)

# Global jobs registry dictionary
jobs = {}

def run_async(func, *args, **kwargs):
    """
    Executes any given function asynchronously in a background thread
    and tracks status/result in global jobs dict.
    """
    job_id = str(uuid.uuid4())
    jobs[job_id] = {
        'status': 'queued',
        'started_at': datetime.utcnow().isoformat(),
        'result': None,
        'error': None
    }
    
    def wrapper():
        try:
            jobs[job_id]['status'] = 'running'
            result = func(*args, **kwargs)
            jobs[job_id]['result'] = result
            jobs[job_id]['status'] = 'completed'
        except Exception as e:
            jobs[job_id]['status'] = 'failed'
            jobs[job_id]['error'] = str(e)
        finally:
            jobs[job_id]['finished_at'] = datetime.utcnow().isoformat()
            
    thread = threading.Thread(target=wrapper, daemon=True)
    thread.start()
    return job_id

def get_job_status(job_id):
    """Retrieves status dictionary for a job ID."""
    return jobs.get(job_id)

class JobManager:
    """
    Background Thread Pool Manager for executing vulnerability scan jobs asynchronously.
    """

    def __init__(self, max_workers=5):
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.active_jobs = {}

    def submit_scan(self, scan_id, target_url, scan_type, app_context):
        """
        Submits a new vulnerability scan to run in a background worker thread.
        """
        logger.info(f"Submitting scan job ID {scan_id} for target {target_url} ({scan_type})")
        
        engine = DeepScanEngine(scan_id=scan_id, target_url=target_url, scan_type=scan_type, app_context=app_context)
        
        future = self.executor.submit(engine.run)
        self.active_jobs[scan_id] = {
            'future': future,
            'engine': engine,
            'target_url': target_url
        }

        future.add_done_callback(lambda f: self._job_completed_callback(scan_id))
        return future

    def _job_completed_callback(self, scan_id):
        logger.info(f"Job ID {scan_id} execution finished.")
        if scan_id in self.active_jobs:
            del self.active_jobs[scan_id]

    def cancel_job(self, scan_id):
        if scan_id in self.active_jobs:
            future = self.active_jobs[scan_id]['future']
            cancelled = future.cancel()
            if cancelled:
                del self.active_jobs[scan_id]
                logger.info(f"Scan job ID {scan_id} cancelled.")
                return True
            else:
                logger.warning(f"Scan job ID {scan_id} could not be cancelled (already running).")
                return False
        return False

    def is_job_running(self, scan_id):
        return scan_id in self.active_jobs

# Global JobManager instance
job_manager = JobManager(max_workers=int(os.getenv('MAX_THREADS', 5)))
