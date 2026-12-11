"""Default thresholds for authentication rules."""

from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class DetectionConfig:
    brute_force_threshold: int = 5
    brute_force_window: timedelta = timedelta(minutes=5)
    spraying_threshold: int = 10
    spraying_window: timedelta = timedelta(minutes=10)
    suspicious_success_window: timedelta = timedelta(minutes=10)

    def __post_init__(self) -> None:
        for threshold in (self.brute_force_threshold, self.spraying_threshold):
            if type(threshold) is not int or threshold < 1:
                raise ValueError("Detection thresholds must be positive integers")
        for window in (
            self.brute_force_window, self.spraying_window, self.suspicious_success_window
        ):
            if window <= timedelta(0):
                raise ValueError("Detection windows must be positive")
