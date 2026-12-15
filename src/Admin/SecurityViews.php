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

	public function overview( array $settings, array $dataset ): void {
		$days            = self::days();
		$activity        = $this->data->activity( $days );
		$coverage        = WorkspaceData::coverage( $settings );
		$observed        = count( array_filter( $coverage, static fn ( array $entry ): bool => in_array( $entry[1], array( 'partial', 'monitor' ), true ) ) );
		$malware         = $this->data->findingCount( 'files', array( 'Suspicious', 'Matched Hash', 'Review Content' ) );
		$users           = $this->data->findingCount( 'users', array( 'Review Account' ) );
		$vulnerabilities = $this->data->findingCount( 'advisories', array( 'Known Advisory' ) );
		$inventory       = UpdateInventory::read();
		$latest          = $this->jobs->recent()[0] ?? null;
		$submitted       = (bool) $inventory['checked'];
		$dateRange       = match ( $days ) {
			1 => __( 'Today, UTC', 'aegivorn-security' ),
			30 => __( 'Last 30 days, UTC', 'aegivorn-security' ),
			default => __( 'Last 7 days, UTC', 'aegivorn-security' ),
		};
		?>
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
			Workspace::metric( __( 'File findings', 'aegivorn-security' ), self::number( $malware['count'] ?? null ), $malware ? wp_date( 'M j, H:i', $malware['updated'] ) : __( 'No completed file scan', 'aegivorn-security' ), 'scan', 'green', Workspace::url( 'scans', $malware ? array( 'job' => $malware['job'] ) : array() ) );
			Workspace::metric( __( 'Pending updates', 'aegivorn-security' ), self::number( $submitted ? count( $inventory['items'] ) : null ), $submitted ? __( 'WordPress cached inventory', 'aegivorn-security' ) : __( 'Awaiting a WordPress check', 'aegivorn-security' ), 'refresh', 'amber', Workspace::url( 'updates' ) );
			Workspace::metric( __( 'Suspicious accounts', 'aegivorn-security' ), self::number( $users['count'] ?? null ), $users ? wp_date( 'M j, H:i', $users['updated'] ) : __( 'No completed account scan', 'aegivorn-security' ), 'users', 'amber', Workspace::url( 'users' ) );
			Workspace::metric( __( 'Active incidents', 'aegivorn-security' ), self::number( $this->data->incidents() ), __( 'Open, investigating or contained', 'aegivorn-security' ), 'target', 'violet', Workspace::url( 'incidents' ) );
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
			Workspace::metric( __( 'Advisory matches', 'aegivorn-security' ), self::number( $vulnerabilities['count'] ?? null ), $vulnerabilities ? wp_date( 'M j, H:i', $vulnerabilities['updated'] ) : __( 'No completed advisory scan', 'aegivorn-security' ), 'alert', 'green', Workspace::url( 'scans', $vulnerabilities ? array( 'job' => $vulnerabilities['job'] ) : array() ) );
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
						<p><a href="<?php echo esc_url( Workspace::url( 'scans', array( 'job' => (int) $latest['id'] ) ) ); ?>"><?php echo esc_html( '#' . $latest['id'] . ' · ' . $latest['kind'] ); ?></a> <span class="ag-badge"><?php echo esc_html( $latest['status'] ); ?></span></p>
						<p class="ag-caption"><?php echo esc_html( wp_date( DATE_ATOM, (int) $latest['updated'] ) ); ?></p>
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
			$label   = gmdate( 'M j', $bin['date'] );
			$text    = $label . ' · ' . number_format_i18n( $bin['events'] );
			echo '<li class="ag-chart-cell" aria-label="' . esc_attr( $text ) . '" title="' . esc_attr( $text ) . '"><span class="ag-chart-track"><span class="ag-chart-bar" style="' . esc_attr( 'height:' . $percent . '%' ) . '"></span></span><span class="ag-chart-date">';
			if ( count( $bins ) <= 7 || $index === 0 || $index === count( $bins ) - 1 || $index % 5 === 0 ) {
				echo esc_html( gmdate( 'j', $bin['date'] ) );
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
			echo '<li><span class="ag-badge">' . esc_html( $item['severity'] ) . '</span><strong><a href="' . esc_url( Workspace::url( 'events', array( 'reason' => $item['reason'] ) ) ) . '">' . esc_html( ucwords( str_replace( '_', ' ', $item['reason'] ) ) ) . '</a></strong><small>' . esc_html( wp_date( 'M j, H:i', (int) $item['created'] ) ) . '</small></li>';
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
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Coverage by area', 'aegivorn-security' ) . '</h2><a class="button" href="' . esc_url( Workspace::url( 'settings' ) ) . '">' . esc_html__( 'Review settings', 'aegivorn-security' ) . '</a></div>';
		echo '<p class="ag-caption">' . esc_html__( 'Coverage reflects configured controls in their documented scope. It does not estimate the probability of compromise.', 'aegivorn-security' ) . '</p>';
		echo '<div class="aegivorn-table" tabindex="0" role="region" aria-label="' . esc_attr__( 'Coverage by area', 'aegivorn-security' ) . '"><table><thead><tr><th scope="col">' . esc_html__( 'Area', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Status', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Scope', 'aegivorn-security' ) . '</th></tr></thead><tbody>';
		foreach ( WorkspaceData::coverage( $settings ) as [$label, $state, $scope] ) {
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>';
			$this->status( $state );
			echo '</td><td>' . esc_html( $scope ) . '</td></tr>';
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
		$matches = $this->data->findingCount( 'files', array( 'Matched Hash' ) );
		$review  = $this->data->findingCount( 'files', array( 'Suspicious', 'Review Content' ) );
		$secrets = $this->data->findingCount( 'secrets', array( 'Sensitive Data Review' ) );
		$files   = $matches ? Workspace::url( 'scans', array( 'job' => $matches['job'] ) ) : Workspace::url( 'scans' );
		$secret  = $secrets ? Workspace::url( 'scans', array( 'job' => $secrets['job'] ) ) : Workspace::url( 'scans' );
		$date    = $matches ? wp_date( 'M j, H:i', $matches['updated'] ) : __( 'No completed file scan', 'aegivorn-security' );

		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'File entries processed', 'aegivorn-security' ), self::number( $matches['processed'] ?? null ), $date, 'scan', 'violet', $files );
		Workspace::metric( __( 'Exact hash matches', 'aegivorn-security' ), self::number( $matches['count'] ?? null ), $date, 'shield', 'green', $files );
		Workspace::metric( __( 'Content for review', 'aegivorn-security' ), self::number( $review['count'] ?? null ), $date, 'alert', 'amber', $files );
		Workspace::metric( __( 'Sensitive file indicators', 'aegivorn-security' ), self::number( $secrets['count'] ?? null ), $secrets ? wp_date( 'M j, H:i', $secrets['updated'] ) : __( 'No completed sensitive file scan', 'aegivorn-security' ), 'lock', 'blue', $secret );
		echo '</div><div class="ag-grid"><section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Scan and recovery', 'aegivorn-security' ) . '</h2><a class="button button-primary" href="' . esc_url( Workspace::url( 'scans' ) ) . '">' . esc_html__( 'Open scan center', 'aegivorn-security' ) . '</a></div>';
		if ( $matches ) {
			echo '<p>' . esc_html( sprintf( /* translators: %s: skipped file entries. */ __( '%s entries were skipped in the last completed file scan.', 'aegivorn-security' ), self::number( $matches['skipped'] ) ) ) . '</p>';
		}
		echo '<p>' . esc_html__( 'Review a file finding before taking action. Sensitive file results describe local evidence and leave public access unverified.', 'aegivorn-security' ) . '</p><div class="ag-filter-controls"><a class="button" href="' . esc_url( Workspace::url( 'quarantine' ) ) . '">' . esc_html__( 'Quarantine', 'aegivorn-security' ) . '</a><a class="button" href="' . esc_url( Workspace::url( 'datasets' ) ) . '">' . esc_html__( 'Datasets', 'aegivorn-security' ) . '</a></div></section>';
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Recent runtime changes', 'aegivorn-security' ) . '</h2><a href="' . esc_url( Workspace::url( 'events', array( 'module' => 'runtime' ) ) ) . '">' . esc_html__( 'View activity', 'aegivorn-security' ) . '</a></div>';
		$this->timeline( $this->log->byModule( 'runtime', 5 ) );
		echo '</section></div>';
	}

	public function sites(): void {
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Current site', 'aegivorn-security' ) . '</h2><dl class="ag-site-data">';
		$items = array(
			__( 'Site name', 'aegivorn-security' )    => get_bloginfo( 'name' ),
			__( 'Site address', 'aegivorn-security' ) => home_url(),
			'WordPress'                               => get_bloginfo( 'version' ),
			'PHP'                                     => PHP_VERSION,
			'Aegivorn'                                => AEGIVORN_VERSION,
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
		$days = self::days();
		return array(
			'generated'   => gmdate( DATE_ATOM ),
			'version'     => AEGIVORN_VERSION,
			'period_days' => $days,
			'activity'    => $this->data->activity( $days ),
			'scans'       => $this->jobs->recent(),
			'coverage'    => WorkspaceData::coverage( Settings::get() ),
		);
	}
}
