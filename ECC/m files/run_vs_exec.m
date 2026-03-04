% ----------------------------------
% Running time vs Number of Algorithms
% ----------------------------------

Nyangaresi       = [16937  33854  52403  68201  85071];

DAPTS        = [8248  16519  24828  32975  42111];

Khan           = [8109  16202  24799  32911  41380  ];


%D2D           = [96.87  132.93  178.19  213.93  263.57  290.49  341.05  377.48  427.06]; 

figure(1);

bar_handle = bar(5: 5: 25, [Khan'  DAPTS' Nyangaresi'], 'barwidth', 0.8);

set(bar_handle(1), 'FaceColor', [0.18, 0.44, 0.40]);  
set(bar_handle(2), 'FaceColor', [0.63, 0.36, 0.53]);
set(bar_handle(3), 'FaceColor', [0.48, 0.40, 0.28]); 
%set(bar_handle(4), 'FaceColor', [0.7, 0.2, 0.3]);

grid on;

ylim([0, 87000]);
xlim([0, 30]);

%set(gcf,'color','w');
set(gca, 'XTick', 5: 5: 25, 'FontSize', 44);
set(gca, 'YTick', 7000: 20000: 87000,'FontSize', 44);

xlabel('Number of Algorithm Executions', 'FontSize', 46);
ylabel('Running Time (Milliseconds)', 'FontSize', 46);

leg = legend('Khan et al.','D^{3}APTS','Nyangaresi et al.');
%leg = legend('Nyangaresi et al.', 'DAPTS', 'Khan et al.');
%leg = legend('liteA^{4}KAP', 'SLAP-IoD', 'GASE', 'D2D-MAP');

set(leg, 'FontSize', 44);
