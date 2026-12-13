<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Console\Command;

use ReliantUs\MageSentinelShield\Model\EventLogger;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class EventsCommand extends Command
{
    public function __construct(private readonly EventLogger $eventLogger)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('magesentinel:events')
            ->setDescription('Show recent security events')
            ->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Rows', '50')
            ->addOption('ip', null, InputOption::VALUE_REQUIRED, 'Filter by client IP');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $table = new Table($output);
        $table->setHeaders(['Time (UTC)', 'Severity', 'Rule', 'Action', 'IP', 'Score', 'Method', 'URI']);
        $ip = $input->getOption('ip');
        foreach ($this->eventLogger->getRecent((int)$input->getOption('limit'), $ip !== null ? (string)$ip : null) as $row) {
            $table->addRow([
                $row['created_at'], $row['severity'], $row['rule_id'], $row['action'], $row['client_ip'],
                $row['score'], $row['method'], mb_strimwidth((string)$row['uri'], 0, 80, '…'),
            ]);
        }
        $table->render();
        return Command::SUCCESS;
    }
}
