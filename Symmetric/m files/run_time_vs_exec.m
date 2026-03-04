% ----------------------------------
% CPU time vs Number of Executions
% ----------------------------------

x = 50:50:250;

SAAF       = [243.06  413.99  625.71  818.05  1079.87];

LSKE      = [61.09  79.9  115.03  143.9  188.5];

SKAFS         = [185  382  540.66  730.87  934.91];

%x_SAAF = x(1:length(SAAF));

% D2D        = [94.19  132.51  170.58  203.81  247.22  283.65  323.12  358.15  397.79];

colors = {
    [0.18, 0.44, 0.40];
    [0.63, 0.36, 0.53];
    [0.48, 0.40, 0.28];
};
figure(1);

plot(x, SAAF, '-o', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{1});

hold on;

plot(x, LSKE, '-s', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{2});
plot(x, SKAFS, '-.d', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{3});

set(gca, 'XTick', 50: 50: 250, 'FontSize', 48);
set(gca, 'YTick', 50: 250: 1100, 'FontSize', 48);

xlabel('Number of Algorithm Executions', 'FontSize', 50);
ylabel('Running Time (Milliseconds)', 'FontSize', 50);
legend('SAAF-IoD', 'Ashraf et al.', 'SKAFS','FontSize', 52);
xlim([50, 250]);
ylim([0, 1100]);

grid on;

hold off;
