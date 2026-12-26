import os

# Keep retry backoff out of the test runtime; retry behaviour is unchanged.
os.environ.setdefault("OMNI_DOWNLOAD_BACKOFF", "0")
