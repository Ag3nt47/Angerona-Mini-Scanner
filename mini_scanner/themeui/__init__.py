"""AngeronaSuite theme, presentation pacing, and measured progress effects."""
from .progress_ring import ProgressRing, color_for_pct
from .theme import THEMES, build_qss
from .interaction import bind_hover, describe, install_hover_descriptions, interaction_qss, tooltip_text
