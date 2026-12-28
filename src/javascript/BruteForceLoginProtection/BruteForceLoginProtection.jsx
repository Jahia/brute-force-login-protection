import React, {useCallback, useEffect, useRef, useState} from 'react';
import {useMutation, useQuery} from '@apollo/client';
import {useTranslation} from 'react-i18next';
import {Button, Header, LayoutContent, Paper, Typography} from '@jahia/moonstone';
import styles from './BruteForceLoginProtection.module.scss';
import {FLUSH, GET_CLUSTER_STATUS} from './BruteForceLoginProtection.gql';
import {GeneralTab} from './tabs/GeneralTab';
import {JailsTab} from './tabs/JailsTab';
import {BansTab} from './tabs/BansTab';
import {AuditTab} from './tabs/AuditTab';
import {BlocklistTab} from './tabs/BlocklistTab';
import {IntegrationsTab} from './tabs/IntegrationsTab';
import {StatusAlerts} from './tabs/StatusAlerts';
import {useTransientStatus} from './tabs/useTransientStatus';
import {ConfirmDialog} from './ConfirmDialog';

const TABS = [
    {id: 'general', i18n: 'tab.general', Component: GeneralTab},
    {id: 'jails', i18n: 'tab.jails', Component: JailsTab},
    {id: 'bans', i18n: 'tab.bans', Component: BansTab},
    {id: 'blocklist', i18n: 'tab.blocklist', Component: BlocklistTab},
    {id: 'audit', i18n: 'tab.audit', Component: AuditTab},
    {id: 'integrations', i18n: 'tab.integrations', Component: IntegrationsTab}
];

const ClusterStatusBar = () => {
    const {t} = useTranslation('brute-force-login-protection');
    const {data, loading, error} = useQuery(GET_CLUSTER_STATUS, {fetchPolicy: 'network-only'});

    let text;
    let cls;
    if (loading) {
        text = t('cluster.checking');
        cls = styles['bflp_clusterStatus--checking'];
    } else if (error) {
        text = t('cluster.unknown');
        cls = styles['bflp_clusterStatus--unknown'];
    } else {
        const status = data?.bruteForceLoginProtection?.clusterStatus;
        const healthy = status && status.hazelcastRunning && status.nodeCount > 0;
        text = healthy ?
            t('cluster.healthy', {count: status.nodeCount}) :
            t('cluster.degraded');
        cls = healthy ? styles['bflp_clusterStatus--healthy'] : styles['bflp_clusterStatus--degraded'];
    }

    return (
        <div aria-atomic="true" aria-live="polite" className={`${styles.bflp_clusterStatus} ${cls}`} role="status">
            {text}
        </div>
    );
};

export const BruteForceLoginProtectionAdmin = () => {
    const {t} = useTranslation('brute-force-login-protection');
    const [activeTab, setActiveTab] = useState(TABS[0].id);
    const [flushStatus, setFlushStatus] = useTransientStatus();
    const [confirmOpen, setConfirmOpen] = useState(false);
    const tabRefs = useRef([]);

    const [flushAll, {loading: flushing}] = useMutation(FLUSH, {
        refetchQueries: ['GetBannedIps', 'GetTrackedWindows', 'GetAuditLog']
    });

    const activeIndex = TABS.findIndex(tab => tab.id === activeTab);
    const activeTabConfig = TABS[activeIndex] ?? TABS[0];
    const ActiveComponent = activeTabConfig.Component;

    useEffect(() => {
        const baseTitle = `${t('label.title')} - Jahia Administration`;
        document.title = `${t(activeTabConfig.i18n)} - ${baseTitle}`;
        return () => {
            document.title = baseTitle;
        };
    }, [t, activeTabConfig]);

    // F-18: Arrow-key + Home/End roving-tabindex navigation
    const handleTabKeyDown = useCallback(e => {
        let next;
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
            e.preventDefault();
            next = (activeIndex + 1) % TABS.length;
        } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
            e.preventDefault();
            next = (activeIndex - 1 + TABS.length) % TABS.length;
        } else if (e.key === 'Home') {
            e.preventDefault();
            next = 0;
        } else if (e.key === 'End') {
            e.preventDefault();
            next = TABS.length - 1;
        } else {
            return;
        }

        setActiveTab(TABS[next].id);
        tabRefs.current[next]?.focus();
    }, [activeIndex]);

    const handleTabClick = id => {
        setActiveTab(id);
    };

    // F-19: accessible confirm dialog replacing window.confirm
    const handleFlushRequest = () => {
        setConfirmOpen(true);
    };

    const handleFlushConfirm = async () => {
        setConfirmOpen(false);
        try {
            const r = await flushAll();
            setFlushStatus(r.data?.bruteForceLoginProtection?.flush ? 'success' : 'error');
        } catch (err) {
            console.error('Failed to flush:', err);
            setFlushStatus('error');
        }
    };

    const handleFlushCancel = () => {
        setConfirmOpen(false);
    };

    return (
        /* F-01/F-03: region landmark with the name of the admin panel */
        <LayoutContent
            hasPadding
            aria-label={t('label.title')}
            className={styles.bflp_container}
            header={<Header title={t('label.title')}/>}
            role="region"
        >
            <Paper className={styles.bflp_card}>
                <Typography className={styles.bflp_description}>{t('label.description')}</Typography>
                <ClusterStatusBar/>
            </Paper>

            {/* F-18: tablist with arrow-key roving-tabindex */}
            <div aria-label={t('label.tabNavigation')} className={styles.bflp_tabs} role="tablist">
                {TABS.map((tab, i) => (
                    <button
                        key={tab.id}
                        ref={el => {
                            tabRefs.current[i] = el;
                        }}
                        aria-controls="bflp-tabpanel"
                        aria-selected={activeTab === tab.id}
                        className={`${styles.bflp_tab} ${activeTab === tab.id ? styles['bflp_tab--active'] : ''}`}
                        id={`bflp-tab-${tab.id}`}
                        role="tab"
                        tabIndex={activeTab === tab.id ? 0 : -1}
                        type="button"
                        onClick={() => handleTabClick(tab.id)}
                        onKeyDown={handleTabKeyDown}
                    >
                        {t(tab.i18n)}
                    </button>
                ))}
            </div>

            {/* F-02: visually-hidden h2 owning the tab panel, F-03: region role */}
            <div
                aria-labelledby={`bflp-tab-${activeTab}`}
                className={styles.bflp_tabPanelWrapper}
                id="bflp-tabpanel"
                role="tabpanel"
                tabIndex={-1}
            >
                <h2 className={styles.bflp_sr_only}>{t(activeTabConfig.i18n)}</h2>
                <ActiveComponent/>
            </div>

            {/* Flush section */}
            <Paper className={`${styles.bflp_card} ${styles.bflp_flushSection}`}>
                <h2 className={styles.bflp_flushSectionHeading}>{t('flush.title')}</h2>
                <Typography>{t('flush.description')}</Typography>
                {/* F-22/F-25/F-26: pre-rendered live regions */}
                <StatusAlerts
                    errorMessage={t('flush.error')}
                    status={flushStatus}
                    successMessage={t('flush.success')}
                />
                <Button
                    className={`${styles.bflp_target} ${styles.bflp_danger}`}
                    isDisabled={flushing}
                    type="button"
                    size="big"
                    variant="outlined"
                    color="danger"
                    label={flushing ? t('flush.flushing') : t('flush.button')}
                    onClick={handleFlushRequest}
                />
            </Paper>

            {/* F-19/F-30: accessible confirm dialog */}
            <ConfirmDialog
                isOpen={confirmOpen}
                message={t('flush.confirm')}
                onCancel={handleFlushCancel}
                onConfirm={handleFlushConfirm}
            />
        </LayoutContent>
    );
};

export default BruteForceLoginProtectionAdmin;
