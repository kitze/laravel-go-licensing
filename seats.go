package licensing

// DefaultMaxActivationsPerUser is the standard per-seat machine allowance (3 devices per seat).
const DefaultMaxActivationsPerUser = 3

// SeatInput captures subscription seat and active machine counts.
type SeatInput struct {
	Seats                  int
	InvitesCount           int
	MemberCount            int
	OwnerActivations       int
	TotalMemberActivations int
	LicenseActivations     int
	MaxActivationsPerUser  int // defaults to DefaultMaxActivationsPerUser (3) when <= 0
}

// SeatDetails summarizes seat reservations and owner/member activation availability.
type SeatDetails struct {
	ActivatedAllMachines    bool `json:"activatedAllMachines"`
	ActivationsLeftForOwner int  `json:"activationsLeftForOwner"`
	CanOwnerActivate        bool `json:"canOwnerActivate"`
	HasSeatsLeft            bool `json:"hasSeatsLeft"`
	IsSeatLeftForOwner      bool `json:"isSeatLeftForOwner"`
	SeatsLeft               int  `json:"seatsLeft"`
	TotalReservedSeats      int  `json:"totalReservedSeats"`
}

// CalculateSeatDetails computes multi-seat reservation and device limit math.
//
// Each non-owner member and pending invite reserves 1 seat. When the owner has
// at least one active device, the owner also reserves 1 seat. The owner may
// activate up to MaxActivationsPerUser devices as long as a seat remains for
// the owner (Seats - (InvitesCount + MemberCount) > 0). ActivatedAllMachines
// reports whether aggregate active devices have reached total machine capacity
// (Seats * MaxActivationsPerUser), counting owner devices at most once.
func CalculateSeatDetails(in SeatInput) SeatDetails {
	maxPerUser := in.MaxActivationsPerUser
	if maxPerUser <= 0 {
		maxPerUser = DefaultMaxActivationsPerUser
	}
	totalActivated := in.TotalMemberActivations + in.LicenseActivations
	if in.OwnerActivations > totalActivated {
		totalActivated = in.OwnerActivations
	}
	maxMachines := max(0, in.Seats) * maxPerUser
	seatsByOthers := in.InvitesCount + in.MemberCount
	ownerReserved := 0
	if in.OwnerActivations > 0 {
		ownerReserved = 1
	}
	totalReserved := seatsByOthers + ownerReserved
	isSeatLeftForOwner := in.Seats-seatsByOthers > 0
	actsLeftForOwner := 0
	if isSeatLeftForOwner {
		actsLeftForOwner = maxPerUser - in.OwnerActivations
		if actsLeftForOwner < 0 {
			actsLeftForOwner = 0
		}
	}
	seatsLeft := in.Seats - totalReserved
	return SeatDetails{
		ActivatedAllMachines:    totalActivated >= maxMachines,
		ActivationsLeftForOwner: actsLeftForOwner,
		CanOwnerActivate:        actsLeftForOwner > 0,
		HasSeatsLeft:            seatsLeft > 0,
		IsSeatLeftForOwner:      isSeatLeftForOwner,
		SeatsLeft:               seatsLeft,
		TotalReservedSeats:      totalReserved,
	}
}

// CanOwnerActivateSubscription reports whether the subscription owner has both
// an unallocated seat and remaining machine activations.
func CanOwnerActivateSubscription(seats, inviteCount, memberCount, ownerActivations, maxPerUser int) bool {
	return CalculateSeatDetails(SeatInput{
		Seats:                 seats,
		InvitesCount:          inviteCount,
		MemberCount:           memberCount,
		OwnerActivations:      ownerActivations,
		MaxActivationsPerUser: maxPerUser,
	}).CanOwnerActivate
}

// CanMemberActivate reports whether a non-owner seat member can activate another device.
func CanMemberActivate(activeMemberDevices, maxPerUser int) bool {
	if maxPerUser <= 0 {
		maxPerUser = DefaultMaxActivationsPerUser
	}
	return activeMemberDevices < maxPerUser
}

// HasLicenseActivationsLeft reports whether a standalone or subscription-backed
// license has remaining machine activation capacity beyond activeOtherDevices.
func HasLicenseActivationsLeft(activeOtherDevices int, subscriptionSeats *int, quantity int, promoSeats *int) bool {
	var maxActivations int
	if subscriptionSeats != nil && *subscriptionSeats > 0 {
		maxActivations = *subscriptionSeats
	} else {
		pSeats := 1
		if promoSeats != nil && *promoSeats > 0 {
			pSeats = *promoSeats
		}
		maxActivations = quantity * pSeats
	}
	return maxActivations-activeOtherDevices > 0
}
