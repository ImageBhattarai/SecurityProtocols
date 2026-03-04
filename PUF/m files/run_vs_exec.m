% ----------------------------------
% Running time vs Number of Algorithms
% ----------------------------------

pafIoD       = [445.51  864.3  1273.0  1660.14  2074.95];

D2D        = [105.35  230.79  308.3  462.87  536.66];

liteA4           = [102.64  165.56  246.35  341.94  433.93];


pafIoD_100       = [899.14  1738.1  2573.8  3396.3  4250.64];

D2D_100        = [139.3  245.86  329.81  469.3  533.07];

liteA4_100           = [167.57  337.68  515.5  670.5  817.83];

%D2D           = [96.87  132.93  178.19  213.93  263.57  290.49  341.05  377.48  427.06]; 

figure(1);

bar_handle = bar(50: 50: 250, [liteA4'  D2D' pafIoD'], 'barwidth', 0.8);

set(bar_handle(1), 'FaceColor', [0.18, 0.44, 0.40]);  
set(bar_handle(2), 'FaceColor', [0.63, 0.36, 0.53]);
set(bar_handle(3), 'FaceColor', [0.48, 0.40, 0.28]); 
%set(bar_handle(4), 'FaceColor', [0.7, 0.2, 0.3]);

grid on;

ylim([0, 2100]);
xlim([25, 275]);

%set(gcf,'color','w');
set(gca, 'XTick', 50: 50: 250, 'FontSize', 44);
set(gca, 'YTick', 0: 400: 2075,'FontSize', 44);

xlabel('Number of Algorithm Executions', 'FontSize', 46);
ylabel('Running Time (Milliseconds)', 'FontSize', 46);

leg = legend('liteA4', 'D2D-MAP', 'PAF-IoD');
%leg = legend('liteA^{4}KAP', 'SLAP-IoD', 'GASE', 'D2D-MAP');

set(leg, 'FontSize', 44);
