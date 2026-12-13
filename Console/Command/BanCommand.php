<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Console\Command;

use ReliantUs\MageSentinelShield\Model\BanManager;
use ReliantUs\MageSentinelShield\Model\IpMatcher;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class BanCommand extends Command
{
    public function __construct(
        private readonly BanManager $banManager,
        private readonly IpMatcher $ipMatcher
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('magesentinel:ban')
            ->setDescription('List, add or remove IP bans')
            ->addArgument('action', InputArgument::OPTIONAL, 'list|add|remove', 'list')
            ->addArgument('ip', InputArgument::OPTIONAL, 'IP address')
            ->addOption('duration', 'd', InputOption::VALUE_REQUIRED, 'Ban duration in seconds', '86400')
            ->addOption('reason', 'r', InputOption::VALUE_REQUIRED, 'Reason', 'manual');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $action = (string)$input->getArgument('action');
        $ip = (string)$input->getArgument('ip');
        if ($action !== 'list' && !$this->ipMatcher->isValid($ip)) {
            $output->writeln('<error>A valid IP address is required.</error>');
            return Command::INVALID;
        }
        switch ($action) {
            case 'add':
                $this->banManager->ban($ip, (int)$input->getOption('duration'), 'manual: ' . $input->getOption('reason'));
                $output->writeln("<info>Banned {$ip}</info>");
                return Command::SUCCESS;
            case 'remove':
                $this->banManager->unban($ip);
                $output->writeln("<info>Unbanned {$ip}</info>");
                return Command::SUCCESS;
            case 'list':
                $table = new Table($output);
                $table->setHeaders(['IP', 'Reason', 'Score', 'Created (UTC)', 'Expires (UTC)']);
                foreach ($this->banManager->getActive() as $row) {
                    $table->addRow([$row['ip'], $row['reason'], $row['score'], $row['created_at'], $row['expires_at']]);
                }
                $table->render();
                return Command::SUCCESS;
            default:
                $output->writeln('<error>Unknown action. Use list, add or remove.</error>');
                return Command::INVALID;
        }
    }
}
