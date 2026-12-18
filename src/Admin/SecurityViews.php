<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Scan\Jobs;

final class SecurityViews {
	public function __construct( private readonly WorkspaceData $data, private readonly Jobs $jobs, private readonly EventLog $log ) {}

	public static function days(): int {
		$range = absint( Request::input( $_GET, 'days', 2 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only date range.
		return in_array( $range, array( 1, 7, 30 ), true ) ? $range : 7;
	}

	private static function number( ?int $value ): string {
		return $value === null ? '—' : number_format_i18n( $value );
	}

	public function overview( array $settings, array $dataset, ?\Aegivorn\Security\Database\Store $storage = null ): void {
		$days            = self::days();
		$activity        = $this->data->activity( $days );
		$coverage        = WorkspaceData::coverage( $settings );
		$observed        = count( array_filter( $coverage, static fn ( array $entry ): bool => in_array( $entry[1], array( 'partial', 'monitor' ), true ) ) );
		$malware         = $this->data->findingCount( 'files', array( 'Suspicious', 'Matched Hash', 'Review Content' ) );
		$users           = $this->data->findingCount( 'users', array( 'Review Account' ) );
		$vulnerabilities = $this->data->findingCount( 'advisories', array( 'Known Advisory' ) );
		$inventory       = UpdateInventory::read();
		$recentJobs      = $this->jobs->recent();
		$latest          = $recentJobs[0] ?? null;
		$lastValid       = null;
		foreach ( $recentJobs as $rj ) {
			if ( ( $rj['status'] ?? '' ) === 'completed' ) {
				$lastValid = $rj;
				break;
			}
		}
		$submitted = (bool) $inventory['checked'];
		$posture   = $storage !== null ? SecurityScore::evaluate( $settings, $storage ) : null;
		$openInc   = $this->data->incidents();
		$dateRange = match ( $days ) {
			1 => __( 'Today, UTC', 'aegivorn-security' ),
			30 => __( 'Last 30 days, UTC', 'aegivorn-security' ),
			default => __( 'Last 7 days, UTC', 'aegivorn-security' ),
		};
		?>
		<section class="ag-panel" style="margin-bottom:16px">
			<div class="ag-panel-header">
				<h2><?php esc_html_e( 'Action needed & latest valid check', 'aegivorn-security' ); ?></h2>
				<a class="button" href="<?php echo esc_url( Workspace::url( 'coverage' ) ); ?>"><?php esc_html_e( 'Coverage map', 'aegivorn-security' ); ?></a>
			</div>
			<p>
				<strong><?php esc_html_e( 'Action needed:', 'aegivorn-security' ); ?></strong>
				<?php
				$needsCount = (int) ( $openInc ?? 0 ) + (int) ( $malware['count'] ?? 0 ) + (int) ( $users['count'] ?? 0 );
				echo esc_html( $needsCount > 0 ? sprintf( /* translators: %s: count of open items. */ __( '%s item(s) need your review.', 'aegivorn-security' ), number_format_i18n( $needsCount ) ) : __( 'No urgent findings require review.', 'aegivorn-security' ) );
				?>
				· <strong><?php esc_html_e( 'Last valid check:', 'aegivorn-security' ); ?></strong>
				<?php echo esc_html( $lastValid ? '#' . $lastValid['id'] . ' · ' . ReasonLabels::scanKind( (string) $lastValid['kind'] ) . ' (' . wp_date( 'M j, H:i', (int) $lastValid['updated'] ) . ')' : __( 'Not checked yet', 'aegivorn-security' ) ); ?>
				· <strong><?php esc_html_e( 'Next step:', 'aegivorn-security' ); ?></strong>
				<?php
				if ( $posture && $posture['actions'] ) {
					$firstAct = $posture['actions'][0];
					echo '<a href="' . esc_url( Workspace::url( $firstAct['section'] ) ) . '">' . esc_html( $firstAct['label'] ) . '</a>';
				} elseif ( ! $lastValid ) {
					echo '<a href="' . esc_url( Workspace::url( 'scans' ) ) . '">' . esc_html__( 'Run your first baseline/file scan', 'aegivorn-security' ) . '</a>';
				} else {
					echo '<a href="' . esc_url( Workspace::url( 'events' ) ) . '">' . esc_html__( 'Review recent activity', 'aegivorn-security' ) . '</a>';
				}
				?>
			</p>
		</section>
		<?php if ( $storage !== null ) : ?>
			<?php
			$weighted = ReportEnhancer::weightedScore( $settings, $storage );
			$heatmap  = ReportEnhancer::weeklyHeatmap( $storage );
			$wTotal   = (int) $weighted['total'];
			$wColor   = $wTotal >= 80 ? '#10b981' : ( $wTotal >= 55 ? '#f59e0b' : '#ef4444' );
			?>
			<section class="ag-panel" style="margin-bottom:16px">
				<div class="ag-panel-header">
					<h2><?php /* translators: %d: security score out of 100. */ echo esc_html( sprintf( __( 'Live Security Score: %d / 100', 'aegivorn-security' ), $wTotal ) ); ?></h2>
					<a class="button" href="<?php echo esc_url( Workspace::url( 'reports' ) ); ?>"><?php esc_html_e( 'Executive Report', 'aegivorn-security' ); ?></a>
				</div>
				<div class="ag-score-bar-track"><div class="ag-score-bar-fill" style="width:<?php echo (int) $wTotal; ?>%;background:<?php echo esc_attr( $wColor ); ?>"></div></div>
				<div class="ag-pillars-grid">
					<?php foreach ( $weighted['pillars'] as $pil ) : ?>
						<div class="ag-pillar-card">
							<div class="ag-pillar-head"><span><?php echo esc_html( $pil['label'] ); ?></span><strong><?php echo esc_html( $pil['score'] . '/' . $pil['max'] ); ?></strong></div>
							<div class="ag-score-bar-track is-sm"><div class="ag-score-bar-fill" style="width:<?php echo (int) round( ( $pil['score'] / max( 1, $pil['max'] ) ) * 100 ); ?>%;background:<?php echo esc_attr( $pil['color'] ); ?>"></div></div>
						</div>
					<?php endforeach; ?>
				</div>
				<?php if ( $weighted['fixes'] ) : ?>
					<div class="ag-quick-fixes">
						<?php foreach ( $weighted['fixes'] as $fix ) : ?>
							<a class="button button-small" href="<?php echo esc_url( Workspace::url( $fix['section'] ) ); ?>">⚡ <?php echo esc_html( $fix['label'] . ' (+' . $fix['points'] . ')' ); ?></a>
						<?php endforeach; ?>
					</div>
				<?php endif; ?>
			</section>

			<section class="ag-panel" style="margin-bottom:16px">
				<div class="ag-panel-header">
					<h2><?php esc_html_e( 'Weekly Attack Heatmap (7 days × 24 hours)', 'aegivorn-security' ); ?></h2>
					<span class="ag-ev-badge ag-ev-badge--info"><?php /* translators: %s: peak requests per hour. */ echo esc_html( sprintf( __( 'Peak: %s/hr', 'aegivorn-security' ), number_format_i18n( (int) $heatmap['max'] ) ) ); ?></span>
				</div>
				<div class="ag-heatmap-wrap">
					<?php
					$dayLabels = array( __( 'Sun', 'aegivorn-security' ), __( 'Mon', 'aegivorn-security' ), __( 'Tue', 'aegivorn-security' ), __( 'Wed', 'aegivorn-security' ), __( 'Thu', 'aegivorn-security' ), __( 'Fri', 'aegivorn-security' ), __( 'Sat', 'aegivorn-security' ) );
					foreach ( $heatmap['grid'] as $dow => $hours ) :
						?>
						<div class="ag-heatmap-row">
							<span class="ag-heatmap-day"><?php echo esc_html( $dayLabels[ $dow ] ?? '' ); ?></span>
							<div class="ag-heatmap-cells">
								<?php foreach ( $hours as $hr => $cnt ) : ?>
									<?php
									$lvl = $cnt === 0 ? 0 : ( $cnt >= ( $heatmap['max'] * 0.75 ) ? 4 : ( $cnt >= ( $heatmap['max'] * 0.4 ) ? 3 : ( $cnt >= ( $heatmap['max'] * 0.15 ) ? 2 : 1 ) ) );
									?>
									<span class="ag-heatmap-cell is-l<?php echo (int) $lvl; ?>" title="<?php echo esc_attr( sprintf( '%s %02d:00 — %d', $dayLabels[ $dow ] ?? '', $hr, $cnt ) ); ?>"></span>
								<?php endforeach; ?>
							</div>
						</div>
					<?php endforeach; ?>
				</div>
			</section>
		<?php elseif ( $posture !== null ) : ?>
			<section class="ag-panel" style="margin-bottom:16px">
				<div class="ag-panel-header">
					<h2><?php echo esc_html( sprintf( /* translators: 1: numeric score 0-100, 2: letter grade A-D. */ __( 'Configuration score: %1$s / 100 (Grade %2$s)', 'aegivorn-security' ), (string) $posture['score'], $posture['grade'] ) ); ?></h2>
					<a class="button" href="<?php echo esc_url( Workspace::url( 'reports' ) ); ?>"><?php esc_html_e( 'Printable report', 'aegivorn-security' ); ?></a>
				</div>
			</section>
		<?php endif; ?>
		<div class="ag-overview-actions">
			<form method="get" class="ag-filter-controls" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="overview">
				<label for="ag-days"><?php esc_html_e( 'Activity range', 'aegivorn-security' ); ?></label>
				<select id="ag-days" name="days">
					<option value="1" <?php selected( $days, 1 ); ?>><?php esc_html_e( 'Today, UTC', 'aegivorn-security' ); ?></option>
					<option value="7" <?php selected( $days, 7 ); ?>><?php esc_html_e( 'Last 7 days, UTC', 'aegivorn-security' ); ?></option>
					<option value="30" <?php selected( $days, 30 ); ?>><?php esc_html_e( 'Last 30 days, UTC', 'aegivorn-security' ); ?></option>
				</select>
				<button class="button"><?php esc_html_e( 'Apply', 'aegivorn-security' ); ?></button>
			</form>
			<a class="button button-primary" href="<?php echo esc_url( Workspace::url( 'scans' ) ); ?>"><?php Workspace::icon( 'scan' ); ?><?php esc_html_e( 'Open scan center', 'aegivorn-security' ); ?></a>
		</div>
		<div class="ag-metrics">
			<?php
			Workspace::metric( __( 'Observed coverage', 'aegivorn-security' ), number_format_i18n( $observed ) . '/' . number_format_i18n( count( $coverage ) ), __( 'Protected or monitored areas', 'aegivorn-security' ), 'shield', 'violet', Workspace::url( 'coverage' ) );
			Workspace::metric(
				__( 'Recorded blocks', 'aegivorn-security' ),
				self::number( $activity['blocked'] ),
				$dateRange,
				'lock',
				'blue',
				Workspace::url(
					'events',
					array(
						'days'    => $days,
						'outcome' => 'reject',
					)
				)
			);
			$fileCap = $malware ? ( $malware['skipped'] > 0 ? __( 'Incomplete check', 'aegivorn-security' ) : ( $malware['count'] === 0 ? __( 'No findings recorded', 'aegivorn-security' ) : wp_date( 'M j, H:i', $malware['updated'] ) ) ) : __( 'Not checked', 'aegivorn-security' );
			Workspace::metric(
				__( 'File findings', 'aegivorn-security' ),
				self::number( $malware['count'] ?? null ),
				$fileCap,
				'scan',
				$malware && $malware['count'] > 0 ? 'amber' : 'green',
				Workspace::url(
					'scans',
					$malware ? array(
						'tab' => 'findings',
						'job' => $malware['job'],
					) : array( 'tab' => 'new' )
				)
			);
			Workspace::metric( __( 'Pending updates', 'aegivorn-security' ), self::number( $submitted ? count( $inventory['items'] ) : null ), $submitted ? __( 'WordPress cached inventory', 'aegivorn-security' ) : __( 'Not checked', 'aegivorn-security' ), 'refresh', 'amber', Workspace::url( 'updates' ) );
			Workspace::metric( __( 'Account findings', 'aegivorn-security' ), self::number( $users['count'] ?? null ), $users ? ( $users['count'] === 0 ? __( 'No findings recorded', 'aegivorn-security' ) : wp_date( 'M j, H:i', $users['updated'] ) ) : __( 'Not checked', 'aegivorn-security' ), 'users', 'amber', Workspace::url( 'users' ) );
			Workspace::metric( __( 'Active incidents', 'aegivorn-security' ), self::number( $openInc ), __( 'Open, investigating or contained', 'aegivorn-security' ), 'target', 'violet', Workspace::url( 'incidents' ) );
			Workspace::metric(
				__( 'Failed logins', 'aegivorn-security' ),
				self::number( $activity['failed'] ),
				$dateRange,
				'pulse',
				'blue',
				Workspace::url(
					'events',
					array(
						'reason' => 'login_failed',
						'days'   => $days,
					)
				)
			);
			Workspace::metric(
				__( 'Advisory matches', 'aegivorn-security' ),
				self::number( $vulnerabilities['count'] ?? null ),
				$vulnerabilities ? ( $vulnerabilities['count'] === 0 ? __( 'No findings recorded', 'aegivorn-security' ) : wp_date( 'M j, H:i', $vulnerabilities['updated'] ) ) : __( 'Not checked', 'aegivorn-security' ),
				'alert',
				'green',
				Workspace::url(
					'scans',
					$vulnerabilities ? array(
						'tab' => 'findings',
						'job' => $vulnerabilities['job'],
					) : array( 'tab' => 'new' )
				)
			);
			?>
		</div>
		<div class="ag-grid">
			<div class="ag-stack">
				<section class="ag-panel">
					<div class="ag-panel-header"><h2><?php esc_html_e( 'Security activity', 'aegivorn-security' ); ?></h2><span class="ag-badge"><?php echo esc_html( $dateRange ); ?></span></div>
					<?php $this->chart( $activity['bins'] ); ?>
					<p class="ag-caption"><?php esc_html_e( 'Recorded events per calendar day. Logging caps and retention affect these totals.', 'aegivorn-security' ); ?></p>
				</section>
				<section class="ag-panel">
					<div class="ag-panel-header"><h2><?php esc_html_e( 'Recent security events', 'aegivorn-security' ); ?></h2><a href="<?php echo esc_url( Workspace::url( 'events' ) ); ?>"><?php esc_html_e( 'View activity', 'aegivorn-security' ); ?></a></div>
					<?php $this->timeline( $this->log->recent( PHP_INT_MAX, 5 ) ); ?>
				</section>
			</div>
			<div class="ag-stack">
				<section class="ag-panel">
					<div class="ag-panel-header"><h2><?php esc_html_e( 'Protection status', 'aegivorn-security' ); ?></h2><a href="<?php echo esc_url( Workspace::url( 'settings' ) ); ?>"><?php esc_html_e( 'Settings', 'aegivorn-security' ); ?></a></div>
					<ul class="ag-status-list">
						<?php foreach ( array_slice( $coverage, 0, 5 ) as [$label, $state] ) : ?>
							<li><strong><?php echo esc_html( $label ); ?></strong><?php $this->status( $state ); ?></li>
						<?php endforeach; ?>
					</ul>
				</section>
				<section class="ag-panel">
					<h2><?php esc_html_e( 'Latest scan', 'aegivorn-security' ); ?></h2>
					<?php if ( $latest ) : ?>
						<p><a href="<?php echo esc_url( Workspace::url( 'scans', array( 'job' => (int) $latest['id'] ) ) ); ?>"><?php echo esc_html( '#' . $latest['id'] . ' · ' . ReasonLabels::scanKind( (string) $latest['kind'] ) ); ?></a> <span class="ag-badge"><?php echo esc_html( ReasonLabels::jobStatus( (string) $latest['status'] ) ); ?></span></p>
						<p class="ag-caption"><?php echo esc_html( Workspace::formatTime( (int) $latest['updated'] ) ); ?></p>
						<?php
					else :
						?>
						<p><?php esc_html_e( 'No scan history', 'aegivorn-security' ); ?></p><?php endif; ?>
					<p class="ag-caption">
					<?php
						/* translators: %s: advisory dataset date. */
						echo esc_html( sprintf( __( 'Advisory dataset dated %s', 'aegivorn-security' ), $dataset['date'] ) );
					?>
					</p>
				</section>
			</div>
		</div>
		<?php
	}

	private function chart( array $bins ): void {
		if ( ! $bins ) {
			echo '<p>' . esc_html__( 'Security event storage is unavailable.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$max = max( 1, ...array_column( $bins, 'events' ) );
		echo '<ol class="ag-chart" aria-label="' . esc_attr__( 'Recorded events by UTC day', 'aegivorn-security' ) . '">';
		foreach ( $bins as $index => $bin ) {
			$percent = (int) round( 100 * $bin['events'] / $max );
			$label   = function_exists( 'wp_date' ) ? (string) wp_date( 'M j', $bin['date'] ) : gmdate( 'M j', $bin['date'] );
			$text    = $label . ' · ' . number_format_i18n( $bin['events'] );
			echo '<li class="ag-chart-cell" aria-label="' . esc_attr( $text ) . '" title="' . esc_attr( $text ) . '"><span class="ag-chart-track"><span class="ag-chart-bar" style="' . esc_attr( 'height:' . $percent . '%' ) . '"></span></span><span class="ag-chart-date">';
			if ( count( $bins ) <= 7 || $index === 0 || $index === count( $bins ) - 1 || $index % 5 === 0 ) {
				echo esc_html( function_exists( 'wp_date' ) ? (string) wp_date( 'j', $bin['date'] ) : gmdate( 'j', $bin['date'] ) );
			}
			echo '</span></li>';
		}
		echo '</ol>';
	}

	public function timeline( array $rows ): void {
		if ( ! $rows ) {
			echo '<p class="ag-muted">' . esc_html__( 'No recorded events for this view.', 'aegivorn-security' ) . '</p>';
			return;
		}
		echo '<ol class="ag-timeline">';
		foreach ( $rows as $item ) {
			echo '<li><span class="ag-badge">' . esc_html( ReasonLabels::severity( (string) $item['severity'] ) ) . '</span><strong><a href="' . esc_url( Workspace::url( 'events', array( 'reason' => $item['reason'] ) ) ) . '">' . esc_html( ReasonLabels::describe( (string) $item['reason'] ) ) . '</a></strong><small>' . esc_html( Workspace::formatTime( (int) $item['created'] ) ) . '</small></li>';
		}
		echo '</ol>';
	}

	private function status( string $state ): void {
		[$text, $tone] = match ( $state ) {
			'partial' => array( __( 'Partial coverage', 'aegivorn-security' ), 'green' ),
			'monitor' => array( __( 'Monitoring only', 'aegivorn-security' ), 'blue' ),
			'disabled' => array( __( 'Disabled', 'aegivorn-security' ), 'amber' ),
			'unsupported' => array( __( 'Outside scope', 'aegivorn-security' ), 'amber' ),
			'untested' => array( __( 'Not tested', 'aegivorn-security' ), 'amber' ),
			default => array( __( 'Unknown', 'aegivorn-security' ), 'violet' ),
		};
		echo '<span class="ag-badge ag-tone-' . esc_attr( $tone ) . '">' . esc_html( $text ) . '</span>';
	}

	public function coverage( array $settings ): void {
		$targets = array(
			__( 'Sign-in and password recovery', 'aegivorn-security' ) => array( 'settings', array( 'tab' => 'auth' ) ),
			__( 'Registration', 'aegivorn-security' )     => array( 'users', array() ),
			__( 'Request firewall', 'aegivorn-security' ) => array( 'firewall', array() ),
			__( 'Checkout', 'aegivorn-security' )         => array( 'settings', array( 'tab' => 'commerce' ) ),
			__( 'Uploads', 'aegivorn-security' )          => array( 'settings', array( 'tab' => 'commerce' ) ),
			'REST API'                                    => array( 'firewall', array( 'tab' => 'rules' ) ),
			__( 'Repeated user 404s', 'aegivorn-security' ) => array( 'settings', array( 'tab' => 'firewall' ) ),
			__( 'Filesystem', 'aegivorn-security' )       => array( 'scans', array() ),
			__( 'Database', 'aegivorn-security' )         => array( 'scans', array() ),
			__( 'Scheduled jobs', 'aegivorn-security' )   => array( 'diagnostics', array() ),
		);
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Coverage by area', 'aegivorn-security' ) . '</h2><a class="button" href="' . esc_url( Workspace::url( 'settings' ) ) . '">' . esc_html__( 'Review settings', 'aegivorn-security' ) . '</a></div>';
		echo '<p class="ag-caption">' . esc_html__( 'Coverage reflects configured controls, evaluation basis, and documented limitations.', 'aegivorn-security' ) . '</p>';
		echo '<div class="aegivorn-table" tabindex="0" role="region" aria-label="' . esc_attr__( 'Coverage by area', 'aegivorn-security' ) . '"><table><thead><tr><th scope="col">' . esc_html__( 'Area', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Status', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Evaluation basis & limitation', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Control', 'aegivorn-security' ) . '</th></tr></thead><tbody>';
		foreach ( WorkspaceData::coverage( $settings ) as [$label, $state, $scope] ) {
			$link = $targets[ $label ] ?? array( 'settings', array() );
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>';
			$this->status( $state );
			echo '</td><td>' . esc_html( $scope ) . '</td><td><a class="button button-small" href="' . esc_url( Workspace::url( $link[0], $link[1] ) ) . '">' . esc_html__( 'Open control', 'aegivorn-security' ) . '</a></td></tr>';
		}
		echo '</tbody></table></div></section>';
	}

	public function firewall(): void {
		$mode  = Request::input( $_GET, 'simulate', 12 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only historical simulation.
		$modes = array(
			'monitor'  => __( 'Monitor only', 'aegivorn-security' ),
			'balanced' => __( 'Balanced', 'aegivorn-security' ),
			'strict'   => __( 'Strict', 'aegivorn-security' ),
		);
		$mode  = isset( $modes[ $mode ] ) ? $mode : 'balanced';
		$stats = $this->data->simulator( $mode, time() - 7 * DAY_IN_SECONDS );
		?>
		<section class="ag-panel">
			<div class="ag-panel-header"><h2><?php esc_html_e( 'Policy simulator', 'aegivorn-security' ); ?></h2><a class="button" href="<?php echo esc_url( Workspace::url( 'events', array( 'module' => 'firewall' ) ) ); ?>"><?php esc_html_e( 'Firewall events', 'aegivorn-security' ); ?></a></div>
			<form method="get" class="ag-filter-controls" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="firewall">
				<label for="ag-simulate"><?php esc_html_e( 'Proposed firewall mode', 'aegivorn-security' ); ?></label>
				<select id="ag-simulate" name="simulate">
				<?php
				foreach ( $modes as $value => $label ) :
					?>
					<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $mode, $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select>
				<button class="button button-primary"><?php esc_html_e( 'Compare decisions', 'aegivorn-security' ); ?></button>
			</form>
			<p class="ag-caption"><?php esc_html_e( 'Compares up to 1,000 recorded firewall signals from the past seven days using the current rule shadow settings.', 'aegivorn-security' ); ?></p>
			<div class="ag-metrics">
				<?php
				Workspace::metric( __( 'Signals reviewed', 'aegivorn-security' ), self::number( $stats['total'] ), '', 'scan', 'violet' );
				Workspace::metric( __( 'Would allow', 'aegivorn-security' ), self::number( $stats['allow'] ), '', 'shield', 'green' );
				Workspace::metric( __( 'Would block', 'aegivorn-security' ), self::number( $stats['reject'] ), '', 'lock', 'amber' );
				Workspace::metric( __( 'Changed decisions', 'aegivorn-security' ), self::number( $stats['changed'] ), '', 'layers', 'blue' );
				?>
			</div>
			<?php
			if ( $stats['unknown'] ) :
				?>
				<p><?php echo esc_html( sprintf( /* translators: %s: count of unmatched historical rule signals. */ __( 'Insufficient evidence for %s recorded signals.', 'aegivorn-security' ), number_format_i18n( $stats['unknown'] ) ) ); ?></p><?php endif; ?>
			<?php if ( $stats['rules'] ) : ?>
				<div class="aegivorn-table" tabindex="0" role="region" aria-label="<?php esc_attr_e( 'Rule impact', 'aegivorn-security' ); ?>"><table><thead><tr><th scope="col"><?php esc_html_e( 'Reason code', 'aegivorn-security' ); ?></th><th scope="col"><?php esc_html_e( 'Confidence', 'aegivorn-security' ); ?></th><th scope="col"><?php esc_html_e( 'Would allow', 'aegivorn-security' ); ?></th><th scope="col"><?php esc_html_e( 'Would block', 'aegivorn-security' ); ?></th></tr></thead><tbody>
				<?php
				foreach ( $stats['rules'] as $reason => $rule ) :
					?>
					<tr><th scope="row"><a href="<?php echo esc_url( Workspace::url( 'events', array( 'reason' => $reason ) ) ); ?>"><?php echo esc_html( $reason ); ?></a></th><td><?php echo esc_html( self::number( $rule['confidence'] ) ); ?></td><td><?php echo esc_html( self::number( $rule['allow'] ) ); ?></td><td><?php echo esc_html( self::number( $rule['reject'] ) ); ?></td></tr><?php endforeach; ?>
				</tbody></table></div>
				<?php
			else :
				?>
				<p class="ag-muted"><?php esc_html_e( 'No comparable firewall signals for this period.', 'aegivorn-security' ); ?></p><?php endif; ?>
		</section>
		<?php
	}

	public function antivirus(): void {
		$avFilter  = Request::input( $_GET, 'av_filter', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only antivirus queue filter.
		$avFilter  = in_array( $avFilter, array( 'all', 'matched', 'suspicious', 'secrets' ), true ) ? $avFilter : 'all';
		$hideCache = Request::input( $_GET, 'hide_cache', 2 ) === '1'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only antivirus queue filter.
		$matches   = $this->data->findingCount( 'files', array( 'Matched Hash' ) );
		$review    = $this->data->findingCount( 'files', array( 'Suspicious', 'Review Content' ) );
		$secrets   = $this->data->findingCount( 'secrets', array( 'Sensitive Data Review' ) );
		$filesUrl  = static fn ( string $f, ?bool $hc = null ): string => Workspace::url(
			'antivirus',
			array(
				'av_filter'  => $f,
				'hide_cache' => ( $hc ?? $hideCache ) ? '1' : '0',
			)
		);
		$date      = $matches ? wp_date( 'M j, H:i', $matches['updated'] ) : __( 'Not checked', 'aegivorn-security' );

		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'File entries processed', 'aegivorn-security' ), self::number( $matches['processed'] ?? null ), $date, 'scan', 'violet', $filesUrl( 'all' ) );
		Workspace::metric( __( 'Exact hash matches', 'aegivorn-security' ), self::number( $matches['count'] ?? null ), $date, 'alert', $matches && $matches['count'] > 0 ? 'amber' : 'blue', $filesUrl( 'matched' ) );
		Workspace::metric( __( 'Suspicious content', 'aegivorn-security' ), self::number( $review['count'] ?? null ), $date, 'alert', 'amber', $filesUrl( 'suspicious' ) );
		Workspace::metric( __( 'Sensitive file indicators', 'aegivorn-security' ), self::number( $secrets['count'] ?? null ), $secrets ? wp_date( 'M j, H:i', $secrets['updated'] ) : __( 'Not checked', 'aegivorn-security' ), 'lock', 'blue', $filesUrl( 'secrets' ) );
		echo '</div>';

		$queueRows = array();
		if ( in_array( $avFilter, array( 'all', 'matched', 'suspicious' ), true ) && $matches ) {
			$allowedClasses = $avFilter === 'matched' ? array( 'Matched Hash' ) : ( $avFilter === 'suspicious' ? array( 'Suspicious', 'Review Content' ) : array( 'Matched Hash', 'Suspicious', 'Review Content' ) );
			foreach ( $this->jobs->findings( (int) $matches['job'], 0, false ) as $fr ) {
				if ( in_array( (string) $fr['classification'], $allowedClasses, true ) ) {
					$queueRows[] = $fr + array( 'updated' => $matches['updated'] );
				}
			}
		}
		if ( in_array( $avFilter, array( 'all', 'secrets' ), true ) && $secrets ) {
			foreach ( $this->jobs->findings( (int) $secrets['job'], 0, false ) as $sr ) {
				if ( (string) $sr['classification'] === 'Sensitive Data Review' ) {
					$queueRows[] = $sr + array( 'updated' => $secrets['updated'] );
				}
			}
		}

		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'File review queue', 'aegivorn-security' ) . '</h2>';
		echo '<div class="ag-filter-controls"><a class="button' . ( $avFilter === 'all' ? ' button-primary' : '' ) . '" href="' . esc_url( $filesUrl( 'all' ) ) . '">' . esc_html__( 'All', 'aegivorn-security' ) . '</a> ';
		echo '<a class="button' . ( $avFilter === 'matched' ? ' button-primary' : '' ) . '" href="' . esc_url( $filesUrl( 'matched' ) ) . '">' . esc_html__( 'Exact hash match', 'aegivorn-security' ) . '</a> ';
		echo '<a class="button' . ( $avFilter === 'suspicious' ? ' button-primary' : '' ) . '" href="' . esc_url( $filesUrl( 'suspicious' ) ) . '">' . esc_html__( 'Suspicious content', 'aegivorn-security' ) . '</a> ';
		echo '<a class="button' . ( $avFilter === 'secrets' ? ' button-primary' : '' ) . '" href="' . esc_url( $filesUrl( 'secrets' ) ) . '">' . esc_html__( 'Sensitive data', 'aegivorn-security' ) . '</a> ';
		echo '<a class="button' . ( $hideCache ? ' button-primary' : '' ) . '" href="' . esc_url( $filesUrl( $avFilter, ! $hideCache ) ) . '">' . esc_html( $hideCache ? __( 'Showing real threats (Cache hidden)', 'aegivorn-security' ) : __( 'Hide cache false positives', 'aegivorn-security' ) ) . '</a></div></div>';
		if ( $queueRows ) {
			echo '<div class="aegivorn-table" tabindex="0" role="region" aria-label="' . esc_attr__( 'File review queue', 'aegivorn-security' ) . '"><table><thead><tr><th scope="col">' . esc_html__( 'Path', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Classification & Confidence', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Detected', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Review', 'aegivorn-security' ) . '</th></tr></thead><tbody>';
			$shownAv = 0;
			foreach ( $queueRows as $qr ) {
				$conf = ReportEnhancer::fileConfidence( (string) $qr['target'], (string) $qr['classification'] );
				if ( $hideCache && $conf['cls'] === 'low' ) {
					continue;
				}
				++$shownAv;
				$details = json_decode( (string) ( $qr['details'] ?? '' ), true );
				$reason  = is_array( $details ) && is_string( $details['reason'] ?? null ) ? $details['reason'] : (string) $qr['classification'];
				echo '<tr><td><code dir="ltr">' . esc_html( (string) $qr['target'] ) . '</code></td><td>' . esc_html( (string) $qr['classification'] ) . ' <span class="ag-ev-badge ag-ev-badge--' . esc_attr( $conf['cls'] ) . '">' . esc_html( $conf['label'] ) . '</span><br><small>' . esc_html( $reason ) . '</small></td><td>' . esc_html( Workspace::formatTime( (int) $qr['updated'] ) ) . '</td><td><a class="button button-small" href="' . esc_url(
					Workspace::url(
						'scans',
						array(
							'tab' => 'findings',
							'job' => (int) $qr['job_id'],
						)
					)
				) . '">' . esc_html__( 'Inspect & Diff', 'aegivorn-security' ) . '</a></td></tr>';
			}
			if ( $shownAv === 0 ) {
				echo '<tr><td colspan="4">' . esc_html__( 'All queued entries in this filter are low-confidence cache files.', 'aegivorn-security' ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
		} else {
			echo '<p>' . esc_html__( 'No queued file findings match this filter. Sensitive file contents are never displayed here.', 'aegivorn-security' ) . '</p>';
		}
		echo '<div class="ag-filter-controls" style="margin-top:12px"><a class="button" href="' . esc_url( Workspace::url( 'scans' ) ) . '">' . esc_html__( 'Open scan center', 'aegivorn-security' ) . '</a><a class="button" href="' . esc_url( Workspace::url( 'quarantine' ) ) . '">' . esc_html__( 'Quarantine', 'aegivorn-security' ) . '</a></div></section>';
		echo '<section class="ag-panel ag-section-gap"><div class="ag-panel-header"><h2>' . esc_html__( 'Recent runtime changes', 'aegivorn-security' ) . '</h2><a href="' . esc_url( Workspace::url( 'events', array( 'module' => 'runtime' ) ) ) . '">' . esc_html__( 'View activity', 'aegivorn-security' ) . '</a></div>';
		$this->timeline( $this->log->byModule( 'runtime', 5 ) );
		echo '</section>';
	}

	public function sites(): void {
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Current installation & WordPress Multisite', 'aegivorn-security' ) . '</h2><dl class="ag-site-data">';
		$items = array(
			__( 'Site name', 'aegivorn-security' )    => get_bloginfo( 'name' ),
			__( 'Site address', 'aegivorn-security' ) => home_url(),
			__( 'Architecture', 'aegivorn-security' ) => is_multisite() ? __( 'WordPress Multisite Network', 'aegivorn-security' ) : __( 'Single WordPress installation', 'aegivorn-security' ),
			'WordPress'                               => get_bloginfo( 'version' ),
			'PHP'                                     => PHP_VERSION,
			__( 'Aegivorn', 'aegivorn-security' )     => AEGIVORN_VERSION,
		);
		foreach ( $items as $label => $value ) {
			echo '<dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( $value ) . '</dd>';
		}
		echo '</dl>';
		if ( is_multisite() && current_user_can( 'manage_sites' ) ) {
			echo '<p><a class="button" href="' . esc_url( network_admin_url( 'sites.php' ) ) . '">' . esc_html__( 'Open WordPress network sites', 'aegivorn-security' ) . '</a></p>';
		}
		echo '</section>';
	}

	public function report(): array {
		$days     = self::days();
		$cacheKey = 'sec_report_' . $days;
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( $cacheKey, 'aegivorn_stats' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$activity  = $this->data->activity( $days );
		$openInc   = $this->data->incidents();
		$malware   = $this->data->findingCount( 'files', array( 'Suspicious', 'Matched Hash', 'Review Content' ) );
		$users     = $this->data->findingCount( 'users', array( 'Review Account' ) );
		$remaining = (int) ( $openInc ?? 0 ) + (int) ( $malware['count'] ?? 0 ) + (int) ( $users['count'] ?? 0 );
		$rep       = array(
			'generated'       => gmdate( DATE_ATOM ),
			'version'         => AEGIVORN_VERSION,
			'period_days'     => $days,
			'activity'        => $activity,
			'open_incidents'  => $openInc,
			'new_findings'    => (int) ( $malware['count'] ?? 0 ) + (int) ( $users['count'] ?? 0 ),
			'actions_taken'   => $activity['blocked'],
			'remaining_items' => $remaining,
			'scans'           => $this->jobs->recent(),
			'coverage'        => WorkspaceData::coverage( Settings::get() ),
			'powered_by'      => 'Aegivorn Security · https://milmit.net',
		);
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( $cacheKey, $rep, 'aegivorn_stats', 180 );
		}
		return $rep;
	}
}
