% ----------------------------------
% CPU time vs Number of Executions
% ----------------------------------

x = 5:5:25;

SAAF       = [21  45  67  84  125];

LSKE      = [3.6  8.86  11.9  17  20.52];

SKAFS         = [19.8  39.5  58.2  78.83  119.7];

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

set(gca, 'XTick', 5: 5: 25, 'FontSize', 48);
set(gca, 'YTick', 0: 30: 120, 'FontSize', 48);

xlabel('Number of Algorithm Executions', 'FontSize', 50);
ylabel('Running Time (Milliseconds)', 'FontSize', 50);
legend('SAAF-IoD', 'Ashraf et al.', 'SKAFS','FontSize', 52);
xlim([5, 25]);
ylim([0, 120]);

grid on;

hold off;
