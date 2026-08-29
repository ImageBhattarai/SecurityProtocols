% ----------------------------------
% Citation Count Breakdown
% Independent and Dependent Citations
% ----------------------------------

Independent = 66;
Dependent   = 6;
Total       = 72;

citation_counts = [Independent Dependent];
citation_percentages = (citation_counts / Total) * 100;

figure(1);

% Create separate bars so legend shows both categories
hold on;
b1 = bar(1, Independent, 'barwidth', 0.7);
b2 = bar(2, Dependent,   'barwidth', 0.7);

set(b1, 'FaceColor', [0.00, 0.45, 0.74]);  % Blue
set(b2, 'FaceColor', [0.85, 0.33, 0.10]);  % Orange

grid on;

ylim([0, 80]);
xlim([0, 3]);

set(gca, 'XTick', 1:2, ...
         'XTickLabel', {'Independent', 'Dependent'}, ...
         'FontSize', 44);

set(gca, 'YTick', 0:10:80, 'FontSize', 44);

xlabel('Citation Category', 'FontSize', 46);
ylabel('Number of Citations', 'FontSize', 46);

title('Citation Count Breakdown as of May 15, 2026', 'FontSize', 46);

leg = legend([b1 b2], {'Independent Citations', 'Dependent Citations'});
set(leg, 'FontSize', 44);

labels = {
    sprintf('%d (%.1f%%)', Independent, citation_percentages(1)), ...
    sprintf('%d (%.1f%%)', Dependent, citation_percentages(2))
    };

text(1:2, citation_counts + 2, labels, ...
    'HorizontalAlignment', 'center', ...
    'FontSize', 36, ...
    'FontWeight', 'bold');

hold off;