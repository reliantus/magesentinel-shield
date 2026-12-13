<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Console\Command;

use ReliantUs\MageSentinelShield\Model\Integrity\Scanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class ScanCommand extends Command
{
    public function __construct(private readonly Scanner $scanner)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('magesentinel:scan')
            ->setDescription('Integrity scan: webshells, skimmer injections, rogue admins/integrations, file drift')
            ->addOption('baseline', null, InputOption::VALUE_NONE, 'Accept the current state as the trusted baseline (after a verified deploy)')
            ->addOption('no-alert', null, InputOption::VALUE_NONE, 'Do not send alerts');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $report = $this->scanner->scan((bool)$input->getOption('baseline'), !$input->getOption('no-alert'));
        $issues = 0;
        foreach ($report as $code => $entry) {
            $output->writeln(sprintf('<info>%s</info> — %s%s', $code, $entry['label'], !empty($entry['baselined']) ? ' (baseline stored)' : ''));
            if (isset($entry['error'])) {
                $output->writeln('  <error>error: ' . $entry['error'] . '</error>');
            }
            foreach (['suspicious' => 'error', 'new' => 'comment', 'changed' => 'comment', 'removed' => 'comment'] as $key => $style) {
                foreach ($entry[$key] as $line) {
                    $issues++;
                    $output->writeln(sprintf('  <%s>[%s]</%s> %s', $style, strtoupper($key), $style, $line));
                }
            }
        }
        $output->writeln($issues ? "<error>{$issues} finding(s)</error>" : '<info>No findings</info>');
        return $issues && !$input->getOption('baseline') ? Command::FAILURE : Command::SUCCESS;
    }
}
