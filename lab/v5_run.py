"""Current V5 runner. Keep the original protocol files byte-identical for replay."""
from unittest.mock import patch

from . import v5, v5_delivery, v5_review


CODE = (*v5.CODE, "v5_delivery.py", "v5_run.py", "v5_run.sh")


def main():
    # The local observer runs in this process. The context restores the historical
    # observer and code list even if OpenClaw fails to launch.
    with patch.object(v5_review, "SingleRequest", v5_delivery.ReviewRequest), patch.object(v5, "CODE", CODE):
        v5.main()


if __name__ == "__main__":
    main()
