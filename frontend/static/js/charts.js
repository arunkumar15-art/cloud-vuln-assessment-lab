// Fetches live stats from the dashboard API and renders Chart.js charts.

async function initDashboardCharts(statsUrl) {
    try {
        const response = await fetch(statsUrl);
        if (!response.ok) throw new Error('Failed to load dashboard stats');
        const data = await response.json();

        renderRiskChart(data.risk_counts);
        renderPortChart(data.port_states);
    } catch (err) {
        console.error(err);
    }
}

function renderRiskChart(riskCounts) {
    const ctx = document.getElementById('riskChart');
    if (!ctx) return;

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(riskCounts),
            datasets: [{
                data: Object.values(riskCounts),
                backgroundColor: ['#7a0d0d', '#d9534f', '#f0ad4e', '#5bc0de', '#6c757d'],
            }],
        },
        options: {
            responsive: true,
            plugins: { legend: { position: 'bottom' } },
        },
    });
}

function renderPortChart(portStates) {
    const ctx = document.getElementById('portChart');
    if (!ctx) return;

    new Chart(ctx, {
        type: 'bar',
        data: {
            labels: Object.keys(portStates),
            datasets: [{
                label: 'Ports',
                data: Object.values(portStates),
                backgroundColor: ['#198754', '#6c757d', '#ffc107'],
            }],
        },
        options: {
            responsive: true,
            plugins: { legend: { display: false } },
            scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
        },
    });
}
