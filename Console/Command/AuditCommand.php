<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Console\Command;

use ReliantUs\MageSentinelShield\Model\Audit\PostureAuditor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class AuditCommand extends Command
{
    public function __construct(private readonly PostureAuditor $auditor)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('magesentinel:audit')
            ->setDescription('Security posture audit of this Adobe Commerce installation')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Output JSON')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Exit non-zero at/above severity (CRITICAL|HIGH|MEDIUM)', '');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $findings = $this->auditor->audit();
        if ($input->getOption('json')) {
            $output->writeln((string)json_encode($findings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        } else {
            $table = new Table($output);
            $table->setHeaders(['Severity', 'Code', 'Check', 'Current', 'Recommendation']);
            foreach ($findings as $finding) {
                $table->addRow([
                    $finding['severity'], $finding['code'], $finding['title'],
                    wordwrap($finding['current'], 40, "\n", true), wordwrap($finding['recommendation'], 70, "\n", true),
                ]);
            }
            $table->render();
            $counts = array_count_values(array_column($findings, 'severity'));
            ksort($counts);
            $output->writeln(implode('  ', array_map(static fn ($k, $v) => "{$k}: {$v}", array_keys($counts), $counts)));
            $output->writeln('');
            $output->writeln('<comment>This audit checks the store from the inside. To check it from the outside, as an attacker sees it,</comment>');
            $output->writeln('<comment>run a MageSentinel scan: https://magesentinel.reliantus.digital/</comment>');
        }
        $failOn = strtoupper((string)$input->getOption('fail-on'));
        $levels = ['CRITICAL' => 0, 'HIGH' => 1, 'MEDIUM' => 2];
        if (isset($levels[$failOn])) {
            foreach ($findings as $finding) {
                if (isset($levels[$finding['severity']]) && $levels[$finding['severity']] <= $levels[$failOn]) {
                    return Command::FAILURE;
                }
            }
        }
        return Command::SUCCESS;
    }
}
