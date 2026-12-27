This folder is filled when the image is built: `collector.py`, the collector as it was signed for the current
`COLLECTOR_REV`, and `collector.py.sig`, its signature. The hub offers them to machines that accept signed
updates. Empty in the repository, and in builds without a release key (`RELEASE_KEY` in gpuwatch.py).
