% ----------------------------------
% CPU time vs Number of Executions
% ----------------------------------

x = 5:5:25;

Rebas = [0.018  0.019  0.026  0.032  0.05];
BAAP  = [5.6  11.2  16.81  22.16  27.3];
PSB   = [0.03  0.056  0.076  0.089  0.148];

colors = {
    [0.18, 0.44, 0.40];
    [0.63, 0.36, 0.53];
    [0.48, 0.40, 0.28];
};

figure(1);

% Main plot
plot(x, Rebas, '-o', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{1});
hold on;

plot(x, BAAP, '-s', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{2});
plot(x, PSB, '-.d', 'LineWidth', 4, 'MarkerSize', 32, 'Color', colors{3});

set(gca, 'XTick', 5:5:25, 'FontSize', 48);
set(gca, 'YTick', 0:5:28, 'FontSize', 48);

xlabel('Number of Algorithm Executions', 'FontSize', 50);
ylabel('Running Time (Seconds)', 'FontSize', 50);

legend('ReBAS', 'BAAP-FIoT', 'PSB-UAKA', 'FontSize', 52, 'Location', 'northwest');

xlim([5, 25]);
ylim([0, 28]);

grid on;

% ----------------------------------
% Zoomed inset for ReBAS and PSB-UAKA
% ----------------------------------

insetAxes = axes('Position', [0.5 0.22 0.30 0.35]);
box on;
hold on;

plot(x, Rebas, '-o', 'LineWidth', 2.5, 'MarkerSize', 12, 'Color', colors{1});
plot(x, PSB, '-.d', 'LineWidth', 2.5, 'MarkerSize', 12, 'Color', colors{3});

xlim([5, 25]);
ylim([0, 0.18]);

set(insetAxes, 'XTick', 5:5:25, 'FontSize', 20);
set(insetAxes, 'YTick', 0:0.05:0.18, 'FontSize', 20);

title('Zoomed View', 'FontSize', 22);
grid on;

hold off;