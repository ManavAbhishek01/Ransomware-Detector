import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

fig, axes = plt.subplots(1, 2, figsize=(14, 6))
fig.patch.set_facecolor('#0d1117')

# Chart 1: Detection Speed
ax1 = axes[0]
ax1.set_facecolor('#161b22')
categories = ['Canary\nTrigger', 'Entropy\nDetection', 'Frequency\nAnalysis']
times = [0.3, 1.1, 1.5]
colors = ['#ff4444', '#ff8800', '#ffcc00']
bars = ax1.bar(categories, times, color=colors, width=0.5)
ax1.set_ylabel("Detection Time (seconds)", color='white')
ax1.set_title("Detection Speed by Method", color='white', fontsize=13)
ax1.tick_params(colors='white')
ax1.spines['bottom'].set_color('white')
ax1.spines['left'].set_color('white')
ax1.spines['top'].set_visible(False)
ax1.spines['right'].set_visible(False)
ax1.set_ylim(0, 2)
for bar, t in zip(bars, times):
    ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.05,
             f"{t}s", ha='center', color='white', fontweight='bold')

# Chart 2: Files Protected
ax2 = axes[1]
ax2.set_facecolor('#161b22')
labels = ['Files Protected', 'Files Lost']
sizes = [99.95, 0.05]
colors2 = ['#00cc66', '#ff4444']
wedges, texts, autotexts = ax2.pie(
    sizes, labels=labels, colors=colors2,
    autopct='%1.2f%%', startangle=90,
    textprops={'color': 'white', 'fontsize': 12}
)
ax2.set_title("Data Protection Rate", color='white', fontsize=13)

plt.suptitle("🛡️ Ransomware Detection System — Results",
             color='white', fontsize=15, fontweight='bold')
plt.tight_layout()
plt.savefig("./logs/report.png", dpi=150,
            bbox_inches='tight', facecolor='#0d1117')
print("[✓] Report saved to logs/report.png")
plt.show()