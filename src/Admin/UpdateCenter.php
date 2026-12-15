<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Http\Request;

final class UpdateCenter {
	public function __construct( private readonly EventLog $log ) {}

	public function render(): void {
		$inventory  = UpdateInventory::read();
		$tabs       = array(
			'all'      => __( 'All', 'aegivorn-security' ),
			'core'     => __( 'Core', 'aegivorn-security' ),
			'plugin'   => __( 'Plugins', 'aegivorn-security' ),
			'theme'    => __( 'Themes', 'aegivorn-security' ),
			'security' => __( 'Security', 'aegivorn-security' ),
		);
		$active     = Request::input( $_GET, 'kind', 12 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only inventory filter.
		$active     = isset( $tabs[ $active ] ) ? $active : 'all';
		$reviewIds  = $this->requestedIds();
		$items      = $inventory['items'];
		$total      = count( $items );
		$allChecked = ! in_array( null, $inventory['counts'], true );
		$when       = $inventory['checked'] ? wp_date( 'M j, H:i', $inventory['checked'] ) : __( 'No cached check', 'aegivorn-security' );
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Pending updates', 'aegivorn-security' ), $allChecked || $total ? number_format_i18n( $total ) : '—', $allChecked ? $when : __( 'Partial inventory', 'aegivorn-security' ), 'refresh', 'violet', Workspace::url( 'updates' ) );
		$labels = array(
			'core'   => array( __( 'Core updates', 'aegivorn-security' ), 'blue' ),
			'plugin' => array( __( 'Plugin updates', 'aegivorn-security' ), 'green' ),
			'theme'  => array( __( 'Theme updates', 'aegivorn-security' ), 'amber' ),
		);
		foreach ( $labels as $type => [$label, $tone] ) {
			$value = $inventory['counts'][ $type ];
			Workspace::metric( $label, $value === null ? '—' : number_format_i18n( $value ), $value === null ? __( 'Awaiting a WordPress check', 'aegivorn-security' ) : __( 'Cached by WordPress', 'aegivorn-security' ), $type, $tone, Workspace::url( 'updates', array( 'kind' => $type ) ) );
		}
		echo '</div>';

		if ( $reviewIds ) {
			$this->review( $items, $reviewIds );
		}

		$filtered = array_values( array_filter( $items, static fn ( array $row ): bool => $active === 'all' || $active === $row['type'] || ( $active === 'security' && $row['advisory'] !== '' ) ) );
		$pages    = max( 1, (int) ceil( count( $filtered ) / 8 ) );
		$page     = absint( Request::input( $_GET, 'update_page', 6 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only inventory pagination.
		$page     = min( $pages, max( 1, $page ) );
		$rows     = array_slice( $filtered, ( $page - 1 ) * 8, 8 );
		?>
		<div class="ag-grid">
			<section class="ag-panel">
				<div class="ag-panel-header">
					<div><h2><?php esc_html_e( 'Pending updates', 'aegivorn-security' ); ?></h2></div>
					<?php if ( current_user_can( 'update_core' ) ) : ?>
						<a class="button" href="<?php echo esc_url( network_admin_url( 'update-core.php' ) ); ?>"><?php Workspace::icon( 'refresh' ); ?><?php esc_html_e( 'WordPress Updates', 'aegivorn-security' ); ?></a>
					<?php endif; ?>
				</div>
				<nav class="ag-tabs" aria-label="<?php esc_attr_e( 'Filter update types', 'aegivorn-security' ); ?>">
					<?php
					foreach ( $tabs as $kind => $label ) :
						$count = match ( $kind ) {
							'all' => $allChecked || $total ? $total : null,
							'security' => $allChecked || $inventory['security'] ? $inventory['security'] : null,
							default => $inventory['counts'][ $kind ],
						};
						?>
						<a href="<?php echo esc_url( Workspace::url( 'updates', array( 'kind' => $kind ) ) ); ?>" 
						<?php
						if ( $active === $kind ) {
							echo 'aria-current="true"'; }
						?>
						><?php echo esc_html( $label . ( $count === null ? '' : ' (' . number_format_i18n( $count ) . ')' ) ); ?></a>
					<?php endforeach; ?>
				</nav>
				<?php if ( $rows ) : ?>
					<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" data-ag-selection>
						<input type="hidden" name="page" value="aegivorn-security">
						<input type="hidden" name="section" value="updates">
						<input type="hidden" name="kind" value="<?php echo esc_attr( $active ); ?>">
						<div class="aegivorn-table ag-updates-table" tabindex="0" role="region" aria-label="<?php esc_attr_e( 'Pending update table', 'aegivorn-security' ); ?>">
							<table>
								<thead><tr>
									<th class="ag-selection" scope="col"><label class="screen-reader-text" for="ag-select-all"><?php esc_html_e( 'Select visible updates', 'aegivorn-security' ); ?></label><input id="ag-select-all" type="checkbox" data-ag-select-all></th>
									<th scope="col"><?php esc_html_e( 'Component', 'aegivorn-security' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Type', 'aegivorn-security' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Installed', 'aegivorn-security' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Available version', 'aegivorn-security' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Risk signal', 'aegivorn-security' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Actions', 'aegivorn-security' ); ?></th>
								</tr></thead>
								<tbody>
								<?php foreach ( $rows as $item ) : ?>
									<tr>
										<td class="ag-selection"><input aria-label="<?php echo esc_attr( sprintf( /* translators: %s: update component name. */ __( 'Select %s', 'aegivorn-security' ), $item['name'] ) ); ?>" type="checkbox" name="selected[]" value="<?php echo esc_attr( $item['id'] ); ?>" data-ag-item></td>
										<td><div class="ag-component-cell"><span class="ag-component-icon"><?php Workspace::icon( $item['type'] ); ?></span><span><strong><?php echo esc_html( $item['name'] ); ?></strong><small class="ag-muted"><?php echo esc_html( get_bloginfo( 'name' ) ); ?></small></span></div></td>
										<td><?php $this->badge( $item['type'] ); ?></td>
										<td><bdi><?php echo esc_html( $item['current'] ); ?></bdi></td>
										<td><bdi><?php echo esc_html( $item['next'] ); ?></bdi></td>
										<td><?php $this->risk( $item ); ?></td>
										<td><a class="button" href="
										<?php
										echo esc_url(
											Workspace::url(
												'updates',
												array(
													'kind' => $active,
													'review' => $item['id'],
												)
											)
										);
										?>
																	#ag-update-review"><?php esc_html_e( 'Review', 'aegivorn-security' ); ?></a></td>
									</tr>
								<?php endforeach; ?>
								</tbody>
							</table>
						</div>
						<div class="ag-update-footer">
							<button class="button button-primary"><?php esc_html_e( 'Review selection', 'aegivorn-security' ); ?></button>
							<?php if ( $pages > 1 ) : ?>
								<nav aria-label="<?php esc_attr_e( 'Update pages', 'aegivorn-security' ); ?>">
									<?php
									if ( $page > 1 ) :
										?>
										<a class="button" href="
										<?php
										echo esc_url(
											Workspace::url(
												'updates',
												array(
													'kind' => $active,
													'update_page' => $page - 1,
												)
											)
										);
										?>
										"><?php esc_html_e( 'Previous', 'aegivorn-security' ); ?></a><?php endif; ?>
									<span class="ag-caption"><?php echo esc_html( number_format_i18n( $page ) . ' / ' . number_format_i18n( $pages ) ); ?></span>
									<?php
									if ( $page < $pages ) :
										?>
										<a class="button" href="
										<?php
										echo esc_url(
											Workspace::url(
												'updates',
												array(
													'kind' => $active,
													'update_page' => $page + 1,
												)
											)
										);
										?>
										"><?php esc_html_e( 'Next', 'aegivorn-security' ); ?></a><?php endif; ?>
								</nav>
							<?php endif; ?>
						</div>
					</form>
				<?php else : ?>
					<p class="ag-empty"><?php echo $inventory['checked'] ? esc_html__( 'No updates in this view.', 'aegivorn-security' ) : esc_html__( 'No update cache is available. Open WordPress Updates to check for releases.', 'aegivorn-security' ); ?></p>
				<?php endif; ?>
			</section>
			<div class="ag-stack">
				<?php $this->nativePolicy(); ?>
				<section class="ag-panel ag-update-checklist">
					<span class="ag-checklist-icon"><?php Workspace::icon( 'shield' ); ?></span>
					<h2><?php esc_html_e( 'Before updating', 'aegivorn-security' ); ?></h2>
					<ul>
						<li><?php esc_html_e( 'Verify a current, restorable backup.', 'aegivorn-security' ); ?></li>
						<li><?php esc_html_e( 'Review minimum versions and compatibility notes.', 'aegivorn-security' ); ?></li>
						<li><?php esc_html_e( 'Schedule storefront changes outside peak hours.', 'aegivorn-security' ); ?></li>
					</ul>
				</section>
			</div>
		</div>
		<?php
		$this->timeline();
	}

	private function requestedIds(): array {
		$single    = Request::input( $_GET, 'review', 24 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only preview.
		$selection = $_GET['selected'] ?? array(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- Each bounded identifier is validated below.
		$selection = is_array( $selection ) ? array_slice( $selection, 0, 8 ) : array();
		if ( $single !== '' ) {
			$selection[] = $single;
		}
		return array_values( array_filter( $selection, static fn ( $key ): bool => is_string( $key ) && (bool) preg_match( '/\A[a-f0-9]{24}\z/D', wp_unslash( $key ) ) ) );
	}

	private function review( array $items, array $ids ): void {
		echo '<section class="ag-panel ag-update-review" id="ag-update-review"><h2>' . esc_html__( 'Update review', 'aegivorn-security' ) . '</h2>';
		$chosen = array_filter( $items, static fn ( array $item ): bool => in_array( $item['id'], $ids, true ) );
		if ( ! $chosen ) {
			echo '<p>' . esc_html__( 'These updates are no longer in the WordPress cache.', 'aegivorn-security' ) . '</p></section>';
			return;
		}
		echo '<p class="ag-muted">' . esc_html__( 'Confirm backup and rollback readiness before opening the native updater. An installed version and cached requirements cannot establish full compatibility.', 'aegivorn-security' ) . '</p><ul class="ag-status-list">';
		foreach ( $chosen as $item ) {
			$compatibility = UpdateInventory::compatibility( $item );
			$label         = match ( $compatibility ) {
				'incompatible' => __( 'Minimum requirements are not met', 'aegivorn-security' ),
				'meets' => __( 'Meets published minimums', 'aegivorn-security' ),
				'partial' => __( 'Partial requirements available', 'aegivorn-security' ),
				default => __( 'Compatibility unknown', 'aegivorn-security' ),
			};
			echo '<li><span><strong>' . esc_html( $item['name'] . ' · ' . $item['current'] . ' → ' . $item['next'] ) . '</strong><br><span class="ag-caption">' . esc_html( $label ) . '</span></span>';
			$url = UpdateInventory::nativeUrl( $item );
			if ( $compatibility !== 'incompatible' && $url ) {
				echo '<a class="button" href="' . esc_url( $url ) . '">' . esc_html__( 'Open WordPress updater', 'aegivorn-security' ) . '</a>';
			}
			echo '</li>';
		}
		echo '</ul></section>';
	}

	private function nativePolicy(): void {
		$automatic = wp_is_auto_update_enabled_for_type( 'plugin' ) || wp_is_auto_update_enabled_for_type( 'theme' );
		$plugins   = count( (array) get_site_option( 'auto_update_plugins', array() ) );
		$themes    = count( (array) get_site_option( 'auto_update_themes', array() ) );
		$core      = get_site_option( 'auto_update_core_major' );
		$next      = wp_next_scheduled( 'wp_version_check' );
		?>
		<section class="ag-panel">
			<div class="ag-panel-header"><h2><?php esc_html_e( 'Auto-updates', 'aegivorn-security' ); ?></h2><span class="ag-badge <?php echo $automatic ? 'ag-tone-green' : 'ag-tone-amber'; ?>"><?php echo $automatic ? esc_html__( 'WordPress enabled', 'aegivorn-security' ) : esc_html__( 'Disabled or unavailable', 'aegivorn-security' ); ?></span></div>
			<ul class="ag-status-list">
				<li><span><?php esc_html_e( 'Core major releases', 'aegivorn-security' ); ?></span><strong>
				<?php
				echo esc_html(
					match ( $core ) {
					'enabled' => __( 'Enabled', 'aegivorn-security' ),
					'disabled' => __( 'Disabled', 'aegivorn-security' ),
					default => __( 'WordPress default', 'aegivorn-security' ) }
				);
				?>
							</strong></li>
				<li><span><?php esc_html_e( 'Plugins opted in', 'aegivorn-security' ); ?></span><strong><?php echo esc_html( number_format_i18n( $plugins ) ); ?></strong></li>
				<li><span><?php esc_html_e( 'Themes opted in', 'aegivorn-security' ); ?></span><strong><?php echo esc_html( number_format_i18n( $themes ) ); ?></strong></li>
				<li><span><?php esc_html_e( 'Next core check', 'aegivorn-security' ); ?></span><strong><?php echo esc_html( $next ? wp_date( 'M j, H:i', $next ) : __( 'Unavailable', 'aegivorn-security' ) ); ?></strong></li>
			</ul>
			<?php
			if ( current_user_can( 'update_plugins' ) ) :
				?>
				<p><a href="<?php echo esc_url( network_admin_url( 'plugins.php' ) ); ?>"><?php esc_html_e( 'Manage in WordPress', 'aegivorn-security' ); ?></a></p><?php endif; ?>
		</section>
		<?php
	}

	private function timeline(): void {
		$rows = $this->log->byModule( 'updates', 5 );
		echo '<section class="ag-panel ag-section-gap"><div class="ag-panel-header"><h2>' . esc_html__( 'Update activity', 'aegivorn-security' ) . '</h2><a href="' . esc_url( Workspace::url( 'events', array( 'module' => 'updates' ) ) ) . '">' . esc_html__( 'View activity', 'aegivorn-security' ) . '</a></div>';
		if ( ! $rows ) {
			echo '<p class="ag-muted">' . esc_html__( 'No WordPress upgrader activity has been recorded.', 'aegivorn-security' ) . '</p></section>';
			return;
		}
		echo '<ol class="ag-timeline">';
		foreach ( $rows as $event ) {
			echo '<li><span class="ag-badge">';
			Workspace::icon( 'refresh' );
			echo '</span><strong>' . esc_html( ucwords( str_replace( '_', ' ', $event['reason'] ) ) ) . '</strong><small>' . esc_html( wp_date( 'M j, H:i', (int) $event['created'] ) ) . '</small></li>';
		}
		echo '</ol></section>';
	}

	private function badge( string $type ): void {
		$label = match ( $type ) {
			'core' => __( 'Core', 'aegivorn-security' ),
			'plugin' => __( 'Plugin', 'aegivorn-security' ),
			default => __( 'Theme', 'aegivorn-security' ),
		};
		$tone = match ( $type ) {
			'core' => 'blue', 'plugin' => 'green', default => 'amber' };
		echo '<span class="ag-badge ag-tone-' . esc_attr( $tone ) . '">' . esc_html( $label ) . '</span>';
	}

	private function risk( array $item ): void {
		if ( $item['advisory'] ) {
			echo '<span class="ag-badge ag-tone-amber" title="' . esc_attr( $item['advisory'] ) . '">' . esc_html__( 'Security fix', 'aegivorn-security' ) . '</span>';
		} elseif ( $item['major'] ) {
			echo '<span class="ag-badge ag-tone-amber">' . esc_html__( 'Major change', 'aegivorn-security' ) . '</span>';
		} else {
			echo '<span class="ag-muted">' . esc_html__( 'Unassessed', 'aegivorn-security' ) . '</span>';
		}
	}
}
