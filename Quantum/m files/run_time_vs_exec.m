% ----------------------------------
% CPU time vs Number of Executions
% ----------------------------------

x = 5:5:25;

QKBAKA       = [50  97  155  197  206];

SKEBA      = [85  145  182  227  279];

PiLike         = [97  196  312  396  492];

%x_SAAF = x(1:length(SAAF));

% D2D        = [94.19  132.51  170.58  203.81  247.22  283.65  323.12  358.15  397.79];

colors = {
    [0.18, 0.44, 0.40];
    [0.63, 0.36, 0.53];
    [0.48, 0.40, 0.28];
};
figure(1);

plot(x, QKBAKA, '-o', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{1});

hold on;

plot(x, SKEBA, '-s', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{2});
plot(x, PiLike, '-.d', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{3});

set(gca, 'XTick', 5: 5: 25, 'FontSize', 48);
set(gca, 'YTick', 0: 100: 500, 'FontSize', 48);

xlabel('Number of Algorithm Executions', 'FontSize', 50);
ylabel('Running Time (Milliseconds)', 'FontSize', 50);
legend('QKBAKA', 'SKEBA', 'PiLike','FontSize', 52);
xlim([5, 25]);
ylim([0, 500]);

grid on;

hold off;
