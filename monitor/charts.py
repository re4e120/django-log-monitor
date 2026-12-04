from django.utils.html import escape


def bar_chart_svg(labels, values, width=640, height=220):
    if not values:
        return ''
    max_value = max(values) or 1
    padding_top = 20
    padding_bottom = 30
    padding_x = 10
    chart_height = height - padding_top - padding_bottom
    slot = (width - padding_x * 2) / len(values)
    bar_width = max(2.0, slot * 0.7)
    parts = [
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg" role="img">'
    ]
    for i, (label, value) in enumerate(zip(labels, values)):
        x = padding_x + i * slot + (slot - bar_width) / 2
        h = chart_height * value / max_value
        y = padding_top + (chart_height - h)
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_width:.1f}" '
            f'height="{h:.1f}" fill="#4a90d9"/>'
        )
        parts.append(
            f'<text x="{x + bar_width / 2:.1f}" y="{y - 4:.1f}" '
            f'text-anchor="middle" font-size="10">{value}</text>'
        )
        parts.append(
            f'<text x="{x + bar_width / 2:.1f}" y="{height - 8}" '
            f'text-anchor="middle" font-size="9">{escape(str(label))}</text>'
        )
    parts.append('</svg>')
    return ''.join(parts)