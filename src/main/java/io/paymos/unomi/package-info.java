/**
 * Apache Unomi 2.x/3.x OSGi connector bridging verified Paymos custodial crypto payment webhooks
 * into Apache Unomi {@link org.apache.unomi.api.Event} objects, {@link org.apache.unomi.api.CustomItem}
 * payloads, and {@link org.apache.unomi.api.Profile} conversion properties via
 * {@link io.paymos.unomi.PaymosRecordPaymentActionExecutor}.
 *
 * <p>Security invariants enforced across this package:
 * <ul>
 *   <li>API keys, signing secrets, webhook secrets, wallet private keys, and raw webhook bodies
 *       are never written into Apache Unomi events or profile properties.</li>
 *   <li>Live ({@code is_test = false}) and Sandbox ({@code is_test = true}) traffic are strictly
 *       partitioned so sandbox webhooks never mutate live profile conversion counters.</li>
 *   <li>Stale or regressive webhooks are suppressed prior to Unomi event dispatch.</li>
 * </ul>
 */
package io.paymos.unomi;
