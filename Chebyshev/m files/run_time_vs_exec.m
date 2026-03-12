% ----------------------------------
% CPU time vs Number of Executions
% ----------------------------------

x = 5:5:25;

polyBlock       = [154  325  477  624  780];

Krishnasrija      = [42  87  127  173  300];

Tomar         = [873  1727  2589  3452  4411];

%x_SAAF = x(1:length(SAAF));

% D2D        = [94.19  132.51  170.58  203.81  247.22  283.65  323.12  358.15  397.79];

colors = {
    [0.18, 0.44, 0.40];
    [0.63, 0.36, 0.53];
    [0.48, 0.40, 0.28];
};
figure(1);

plot(x, polyBlock, '-o', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{1});

hold on;

plot(x, Krishnasrija, '-s', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{2});
plot(x, Tomar, '-.d', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{3});

set(gca, 'XTick', 5: 5: 25, 'FontSize', 48);
set(gca, 'YTick', 0: 1500: 4500, 'FontSize', 48);

xlabel('Number of Algorithm Executions', 'FontSize', 50);
ylabel('Running Time (Milliseconds)', 'FontSize', 50);
legend('polyBlock', 'Krishnasrija et al.', 'Tomar et al.','FontSize', 52);
xlim([5, 25]);
ylim([0, 4500]);

grid on;

hold off;
