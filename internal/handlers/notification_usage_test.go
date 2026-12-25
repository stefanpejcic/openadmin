package handlers

import "testing"

func TestNotifUsage(t *testing.T) {
	u := newNotifUsage(&NotificationDetails{Kind: "disk", Percent: 88.4, Partitions: "/dev/vda2 99G 82G 12G 88% /"}, "Disk usage is 88% (threshold 85%). Sentinel freed 1G but it is still high.")
	if u.Percent != 88 || u.Note != "82G of 99G · alert at 85%" || u.Color != "stroke-yellow-500" || u.More != "Sentinel freed 1G but it is still high." {
		t.Errorf("got %+v", u)
	}
	u = newNotifUsage(&NotificationDetails{Kind: "ram", Percent: 97, UsedMB: 15565, TotalMB: 16384}, "RAM usage is 97% (15565MB of 16384MB, threshold 95%).")
	if u.Note != "15.2 of 16 GB · alert at 95%" || u.Color != "stroke-red-500" || u.More != "" {
		t.Errorf("got %+v", u)
	}
	if u = newNotifUsage(&NotificationDetails{Kind: "cpu", Percent: 98}, "CPU usage is 98% (threshold 95%)."); u.Note != "Alert at 95%" {
		t.Errorf("got %+v", u)
	}
}

func TestNotificationDisks(t *testing.T) {
	d := &NotificationDetails{Partitions: "Filesystem Size Used Avail Use% Mounted on\noverlay 99G 82G 12G 88% /var/lib/containers/a/merged\n/dev/vda2 99G 82G 12G 88% /\n/dev/vda2 99G 82G 12G 88% /mnt/same\nnas:/backup 1T 1G 1T 1% /mnt/my backup\ntmpfs 2G 0 2G 0% /run"}
	got := d.Disks()
	if len(got) != 2 || got[0].Mount != "/" || got[0].Percent != 88 || got[1].Mount != "/mnt/my backup" {
		t.Errorf("got %+v", got)
	}
}
